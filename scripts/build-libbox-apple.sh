#!/bin/zsh
# Compiles the sing-box engine (v1.14.4, patched) into ios/Libbox.xcframework (iOS + simulator + macOS).
set -e
cd "$(dirname "$0")/../sing-box"
python3 ../scripts/patches/reality-client-version.py .
python3 ../scripts/patches/skylarp-protocol.py .
export GOPROXY=https://goproxy.cn,direct GOSUMDB=sum.golang.google.cn
export PATH=$HOME/go/bin:$PATH
rm -rf Libbox.xcframework
# with_low_memory only for iOS/simulator (a packet tunnel extension only gets ~50 MB on iOS);
# macOS keeps full 32 KB buffers and non-low-memory copy paths for higher throughput.
gomobile bind -v -target ios,iossimulator,macos -libname=box -iosversion=15.0 -macosversion=13.0 \
  -tags-not-macos=with_low_memory \
  -trimpath -buildvcs=false \
  -ldflags "-X github.com/sagernet/sing-box/constant.Version=1.14.4 -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid=" \
  -tags with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_dhcp,grpcnotrace,badlinkname,tfogo_checklinkname0 \
  ./experimental/libbox
mkdir -p ../ios
rm -rf ../ios/Libbox.xcframework
mv Libbox.xcframework ../ios/
du -sh ../ios/Libbox.xcframework
