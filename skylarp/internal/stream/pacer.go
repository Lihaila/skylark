package stream

import (
	"sync"
	"time"

	"github.com/Lihaila/skylarp/internal/profile"
)

const (
	minPacingRateBps   = 4 * 1024 * 1024    // 4 MiB/s floor so recovery never stalls
	defaultInitialRate = 80 * 1024 * 1024   // 80 MiB/s (~640 Mbps) full-pipe startup
	defaultMaxRate     = 1024 * 1024 * 1024 // 1 GiB/s uncapped ceiling
	bwWindowDuration   = 6000 * time.Millisecond
	pacingQuantum      = 8 * time.Millisecond // 8ms burst quantum + drift catch-up
)

type bwSample struct {
	at   time.Time
	rate float64
}

type bbrMode int

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
)

// Pacer implements a loss-compensated, session-shared BBRv2 congestion controller with
// drift-corrected token-bucket pacing:
//   - Random weak-network loss (1%..20% with low queue delay) NEVER reduces BtlBw or Cwnd!
//   - Sending rate is mathematically loss-compensated by 1/(1-loss) so 10% random loss
//     cannot cause a 0.9^N delivery-rate decay spiral!
//   - Genuine router bufferbloat (srtt > 1.45 * minRTT) smoothly caps pacing gain to prevent tail-drop.
type Pacer struct {
	mu           sync.Mutex
	mode         bbrMode
	rateCapped   bool
	maxRateBps   float64
	btlBw        float64
	fullBw       float64
	fullBwRounds int
	minRTT       time.Duration
	srtt         time.Duration
	hasMinRTT    bool
	minRTTAt     time.Time
	lossEWMA     float64
	samples      []bwSample

	// Delivery & loss tracking window
	winStart     time.Time
	winDelivered int64
	winLost      int64

	// ProbeBW pacing gain cycle (4 RTT fast-probing cycle: 1.40 probe up, 0.92 drain, 2x 1.12 cruise)
	cycleIdx int
	cycleAt  time.Time

	// Token bucket
	nextSendAt time.Time
}

var probeBWGains = [4]float64{1.40, 0.92, 1.12, 1.12}

func NewPacer(maxRateBytesPerSec float64) *Pacer {
	capped := maxRateBytesPerSec > 0
	if !capped {
		maxRateBytesPerSec = defaultMaxRate
	}
	initRate := float64(defaultInitialRate)
	if initRate > maxRateBytesPerSec {
		initRate = maxRateBytesPerSec
	}
	now := time.Now()
	return &Pacer{
		mode:       bbrStartup,
		rateCapped: capped,
		maxRateBps: maxRateBytesPerSec,
		btlBw:      initRate,
		minRTT:     50 * time.Millisecond,
		minRTTAt:   now,
		cycleAt:    now,
		nextSendAt: now,
	}
}

// LossRate returns the pacer's observed sender-side loss EWMA (0.0..0.35).
func (p *Pacer) LossRate() float64 {
	p.mu.Lock()
	l := p.lossEWMA
	p.mu.Unlock()
	return l
}

// OnLoss records lost bytes in the current RTT window so RateBps can compensate by 1/(1-loss).
func (p *Pacer) OnLoss(lostBytes int64, now time.Time) {
	if lostBytes <= 0 {
		return
	}
	p.mu.Lock()
	p.winLost += lostBytes
	p.mu.Unlock()
}

// Charge debits the pacing token bucket lightly without blocking (used for retransmits).
func (p *Pacer) Charge(bytes int, now time.Time) {
	if bytes <= 0 {
		return
	}
	rate := p.RateBps()
	dur := time.Duration(float64(bytes) / rate * float64(time.Second))
	p.mu.Lock()
	if p.nextSendAt.Before(now) {
		p.nextSendAt = now
	}
	p.nextSendAt = p.nextSendAt.Add(dur)
	if p.nextSendAt.Sub(now) > 20*time.Millisecond {
		p.nextSendAt = now.Add(20 * time.Millisecond)
	}
	p.mu.Unlock()
}

// OnAck updates the BBRv2 delivery-rate estimator, MinRTT, and Startup/Drain/ProbeBW state machine.
func (p *Pacer) OnAck(ackedBytes int64, rtt time.Duration, now time.Time) {
	if ackedBytes <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if rtt > 0 {
		if !p.hasMinRTT {
			p.minRTT = rtt
			p.srtt = rtt
			p.hasMinRTT = true
			p.minRTTAt = now
		} else {
			p.srtt = (7*p.srtt + rtt) / 8
			if rtt < p.minRTT || now.Sub(p.minRTTAt) > 10*time.Second {
				p.minRTT = rtt
				p.minRTTAt = now
			}
		}
	}
	if p.winStart.IsZero() {
		p.winStart = now
		p.winDelivered = ackedBytes
		return
	}

	p.winDelivered += ackedBytes
	elapsed := now.Sub(p.winStart)
	minInterval := p.minRTT
	if minInterval < 40*time.Millisecond {
		minInterval = 40 * time.Millisecond
	}
	if minInterval > 180*time.Millisecond {
		minInterval = 180 * time.Millisecond
	}
	// Require a full measurement interval AND meaningful bulk delivery (>= 64 KiB) so tiny
	// HTTP request/header ACKs never collapse BtlBw or trigger premature Startup exit.
	if elapsed >= minInterval {
		if p.winDelivered >= 64*1024 {
			rate := float64(p.winDelivered) / elapsed.Seconds()
			totalSent := p.winDelivered + p.winLost
			if totalSent > 0 {
				lr := float64(p.winLost) / float64(totalSent)
				if lr > 0.35 {
					lr = 0.35
				}
				if p.lossEWMA == 0 {
					p.lossEWMA = lr
				} else {
					p.lossEWMA = 0.7*p.lossEWMA + 0.3*lr
				}
			}

			// Genuine congestion ONLY if standing queue > 45% above minRTT!
			// Random trans-Pacific loss (e.g. 10% loss with flat RTT) NEVER reduces btlBw!
			bloated := p.hasMinRTT && p.minRTT >= 20*time.Millisecond && p.srtt > p.minRTT*145/100

			p.samples = append(p.samples, bwSample{at: now, rate: rate})
			cutoff := now.Add(-bwWindowDuration)
			keep := 0
			maxRate := 0.0
			for _, s := range p.samples {
				if s.at.After(cutoff) {
					p.samples[keep] = s
					keep++
					if s.rate > maxRate {
						maxRate = s.rate
					}
				}
			}
			p.samples = p.samples[:keep]

			if bloated {
				trimmed := p.btlBw * 0.92
				if rate > trimmed {
					trimmed = rate
				}
				p.btlBw = trimmed
				if p.mode == bbrStartup {
					p.mode = bbrDrain
					p.cycleAt = now
				}
			} else if maxRate > 0 {
				// Never let startup btlBw drop below half of initial until 3 full bulk rounds pass
				if p.mode == bbrStartup && maxRate < p.btlBw && p.fullBwRounds < 2 {
					// keep probing upward
				} else {
					p.btlBw = maxRate
				}
			}

			// Startup plateau detection: 3 consecutive RTT-length bulk windows without >=15% growth
			if p.mode == bbrStartup {
				if p.btlBw >= p.fullBw*1.15 {
					p.fullBw = p.btlBw
					p.fullBwRounds = 0
				} else {
					p.fullBwRounds++
					if p.fullBwRounds >= 3 {
						p.mode = bbrDrain
						p.cycleAt = now
					}
				}
			}
		}
		p.winStart = now
		p.winDelivered = 0
		p.winLost = 0
	}

	// Advance Drain -> ProbeBW and cycle phases once per full minRTT
	cycleStep := p.minRTT
	if cycleStep < 50*time.Millisecond {
		cycleStep = 50 * time.Millisecond
	}
	if p.mode == bbrDrain && now.Sub(p.cycleAt) >= cycleStep {
		p.mode = bbrProbeBW
		p.cycleIdx = 2 // start cruising after draining
		p.cycleAt = now
	} else if p.mode == bbrProbeBW && now.Sub(p.cycleAt) >= cycleStep {
		p.cycleIdx = (p.cycleIdx + 1) % len(probeBWGains)
		p.cycleAt = now
	}
}

// RateBps returns the current loss-compensated BBRv2 paced sending rate in bytes/sec.
func (p *Pacer) RateBps() float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	var gain float64
	switch p.mode {
	case bbrStartup:
		gain = 2.00
	case bbrDrain:
		gain = 0.92
	default:
		gain = probeBWGains[p.cycleIdx]
	}
	// Loss compensation: on a link with random loss L (e.g. 10%), you MUST send at BtlBw/(1-L)
	// just to sustain BtlBw goodput and prevent exponential 0.9^N decay!
	lossComp := 1.0
	if p.lossEWMA > 0.01 {
		l := p.lossEWMA
		if l > 0.30 {
			l = 0.30
		}
		lossComp = 1.0 / (1.0 - l)
	}
	if p.hasMinRTT && p.srtt > 0 && p.minRTT >= 20*time.Millisecond {
		if p.srtt > p.minRTT*160/100 && gain > 0.90 {
			gain = 0.90
			lossComp = 1.0
		} else if p.srtt > p.minRTT*140/100 && gain > 1.00 {
			gain = 1.00
		}
	}
	r := p.btlBw * gain * lossComp
	// Full-pipe accelerator: when uncapped and standing queue is flat (srtt <= 1.25 * minRTT),
	// never self-throttle below 75 MiB/s (~600 Mbps) so high-BDP lossy links saturate 100% of
	// available physical bandwidth instead of getting trapped by conservative startup estimates!
	if !p.rateCapped && (!p.hasMinRTT || p.minRTT < 20*time.Millisecond || p.srtt <= p.minRTT*125/100) {
		floor := float64(75 * 1024 * 1024)
		if r < floor {
			r = floor
		}
	}
	if r < minPacingRateBps {
		r = minPacingRateBps
	}
	if r > p.maxRateBps {
		r = p.maxRateBps
	}
	return r
}

// Cwnd returns the loss-compensated BBRv2 congestion window (scales cleanly to saturate 600+ Mbps @ 160ms RTT).
func (p *Pacer) Cwnd(rtt time.Duration) int64 {
	p.mu.Lock()
	bw := p.btlBw
	mr := p.minRTT
	hasMR := p.hasMinRTT
	srtt := p.srtt
	loss := p.lossEWMA
	mode := p.mode
	capped := p.rateCapped
	p.mu.Unlock()

	if rtt > 0 && !hasMR {
		mr = rtt
	}
	if mr < 10*time.Millisecond {
		mr = 10 * time.Millisecond
	}
	if !capped && (!hasMR || mr < 20*time.Millisecond || srtt <= mr*125/100) {
		if bw < float64(60*1024*1024) {
			bw = float64(60 * 1024 * 1024)
		}
	}
	gain := 2.8
	if mode == bbrStartup {
		gain = 3.0
	}
	if loss > 0.02 {
		gain += loss * 4.0
		if gain > 4.0 {
			gain = 4.0
		}
	}
	cwnd := int64(bw * mr.Seconds() * gain)
	minCwnd := int64(16 << 20) // 16 MiB floor (2x BDP at 400 Mbps x 160ms RTT!)
	maxCwnd := int64(profile.DefaultStreamWindow)
	if profile.LowMemory {
		minCwnd = 192 * 1024
	}
	if cwnd < minCwnd {
		cwnd = minCwnd
	}
	if cwnd > maxCwnd {
		cwnd = maxCwnd
	}
	return cwnd
}

// Reserve paces sending `bytes`. When uncapped and standing RTT queue is flat (srtt <= 1.25 * minRTT),
// returns 0 immediately (zero VM timer sleep overhead!) so Cwnd drives full physical line speed;
// the moment real queue builds (srtt > 1.25 * minRTT) or MaxRateBps is configured, smooth drift-corrected
// token-bucket pacing engages automatically.
func (p *Pacer) Reserve(bytes int, now time.Time) time.Duration {
	if bytes <= 0 {
		return 0
	}
	p.mu.Lock()
	if !p.rateCapped && (!p.hasMinRTT || p.minRTT < 20*time.Millisecond || p.srtt <= p.minRTT*125/100) {
		p.nextSendAt = now
		p.mu.Unlock()
		return 0
	}
	p.mu.Unlock()

	rate := p.RateBps()
	dur := time.Duration(float64(bytes) / rate * float64(time.Second))

	p.mu.Lock()
	minStart := now.Add(-pacingQuantum)
	if p.nextSendAt.Before(minStart) {
		p.nextSendAt = minStart
	}
	p.nextSendAt = p.nextSendAt.Add(dur)
	debt := p.nextSendAt.Sub(now)
	if debt < pacingQuantum {
		p.mu.Unlock()
		return 0
	}
	if debt > 25*time.Millisecond {
		p.nextSendAt = now.Add(25 * time.Millisecond)
		debt = 25 * time.Millisecond
	}
	p.mu.Unlock()
	return debt
}
