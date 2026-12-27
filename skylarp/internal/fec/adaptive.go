package fec

import "math"

// ComputeRepairs computes the minimum number of FEC repair symbols R for a generation of K source
// packets under measured packet loss rate p, such that residual loss probability P(losses > R)
// is <= targetResidual. Returns minRepairs when loss is negligible.
func ComputeRepairs(k int, lossRate, targetResidual float64, minRepairs int) int {
	if k <= 0 {
		return 0
	}
	if targetResidual <= 0 {
		targetResidual = 0.001
	}
	if minRepairs < 0 {
		minRepairs = 0
	}
	if lossRate < 0.001 {
		return minRepairs
	}
	if lossRate > 0.55 {
		lossRate = 0.55
	}
	// Safety margin for burstiness on real international paths (1.25x observed EWMA loss)
	p := lossRate * 1.25
	if p > 0.60 {
		p = 0.60
	}

	maxR := k
	if maxR < 2 {
		maxR = 2
	}
	if maxR > 24 {
		maxR = 24
	}

	for r := minRepairs; r <= maxR; r++ {
		if binomialFailProb(k+r, r, p) <= targetResidual {
			return r
		}
	}
	return maxR
}

// binomialFailProb computes P(X > r) where X ~ Binomial(n, p), i.e., probability that more than
// r packets are lost out of n = k + r total packets.
func binomialFailProb(n, r int, p float64) float64 {
	if p <= 0 {
		return 0
	}
	if p >= 1 {
		return 1
	}
	logP := math.Log(p)
	logQ := math.Log(1 - p)
	logFactN := lgammaInt(n + 1)

	var okProb float64
	for i := 0; i <= r; i++ {
		logComb := logFactN - lgammaInt(i+1) - lgammaInt(n-i+1)
		logTerm := logComb + float64(i)*logP + float64(n-i)*logQ
		okProb += math.Exp(logTerm)
	}
	fail := 1.0 - okProb
	if fail < 0 {
		return 0
	}
	return fail
}

func lgammaInt(n int) float64 {
	v, _ := math.Lgamma(float64(n))
	return v
}
