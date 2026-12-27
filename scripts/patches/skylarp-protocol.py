# Injects the custom skylarp protocol (outbound + inbound) into a fresh sing-box v1.14.4 checkout.
# Idempotent: safe to run repeatedly during build-libbox.sh / build-libbox-apple.sh / windows/build.sh.
import pathlib, shutil, sys

sb = pathlib.Path(sys.argv[1]).resolve()
repo_root = sb.parent

def patch_once(path: pathlib.Path, anchor: str, addition: str, marker: str):
    s = path.read_text()
    if marker in s:
        return False
    if anchor not in s:
        sys.exit(f"skylarp patch: anchor not found in {path}")
    path.write_text(s.replace(anchor, addition, 1))
    return True

# 1. go.mod
gomod = sb / "go.mod"
s = gomod.read_text()
if "github.com/Lihaila/skylarp" not in s:
    s = s.replace("require (\n", "require (\n\tgithub.com/Lihaila/skylarp v0.0.0\n", 1)
    s += "\nreplace github.com/Lihaila/skylarp => ../skylarp\n"
    gomod.write_text(s)

# 2. constant/proxy.go
proxy_go = sb / "constant/proxy.go"
patch_once(proxy_go, '\tTypeAnyTLS             = "anytls"\n', '\tTypeAnyTLS             = "anytls"\n\tTypeSkylarp            = "skylarp"\n', 'TypeSkylarp')
patch_once(proxy_go, '\tcase TypeAnyTLS:\n\t\treturn "AnyTLS"\n', '\tcase TypeAnyTLS:\n\t\treturn "AnyTLS"\n\tcase TypeSkylarp:\n\t\treturn "Skylarp"\n', 'case TypeSkylarp:')

# 3. include/registry.go
reg_go = sb / "include/registry.go"
patch_once(reg_go, '\t"github.com/sagernet/sing-box/protocol/shadowtls"\n', '\t"github.com/sagernet/sing-box/protocol/shadowtls"\n\t"github.com/sagernet/sing-box/protocol/skylarp"\n', 'protocol/skylarp')
patch_once(reg_go, '\tanytls.RegisterInbound(registry)\n', '\tanytls.RegisterInbound(registry)\n\tskylarp.RegisterInbound(registry)\n', 'skylarp.RegisterInbound')
patch_once(reg_go, '\tanytls.RegisterOutbound(registry)\n', '\tanytls.RegisterOutbound(registry)\n\tskylarp.RegisterOutbound(registry)\n', 'skylarp.RegisterOutbound')

# 4. Copy option/skylarp.go and protocol/skylarp/*.go from scripts/patches/skylarp-files if present
patch_files = repo_root / "scripts/patches/skylarp-files"
if patch_files.exists():
    shutil.copy2(patch_files / "option_skylarp.go", sb / "option/skylarp.go")
    dst_proto = sb / "protocol/skylarp"
    dst_proto.mkdir(parents=True, exist_ok=True)
    for name in ("outbound.go", "inbound.go", "skylarp_test.go"):
        src = patch_files / name
        if src.exists():
            shutil.copy2(src, dst_proto / name)

print("skylarp patch: ready")
