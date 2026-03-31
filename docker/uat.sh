#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────
# 0xrev UAT script — run inside the Docker container
# Usage: bash /app/docker/uat.sh
# ──────────────────────────────────────────────────────────
set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'
PASS=0
FAIL=0

check() {
    local desc="$1"
    shift
    echo -n "  $desc ... "
    if "$@" > /dev/null 2>&1; then
        echo -e "${GREEN}PASS${NC}"
        ((PASS++))
    else
        echo -e "${RED}FAIL${NC}"
        ((FAIL++))
    fi
}

echo ""
echo "========================================"
echo "  0xrev UAT — Full Environment Check"
echo "========================================"

# ── 1. Tool availability ──
echo ""
echo -e "${YELLOW}[1/6] Checking tool availability${NC}"
check "uv installed"        uv --version
check "0xrev CLI works"     uv run 0xrev --help
check "capa installed"      capa --version
check "floss installed"     floss --version
check "python available"    python3 --version

# ── 2. YARA rules loaded ──
echo ""
echo -e "${YELLOW}[2/6] Checking YARA rules${NC}"
COMMUNITY_COUNT=$(find /app/rules/yara/community -name "*.yar" -o -name "*.yara" 2>/dev/null | wc -l)
CUSTOM_COUNT=$(find /app/rules/yara/custom -name "*.yar" -o -name "*.yara" 2>/dev/null | wc -l)
echo "  Community rules: $COMMUNITY_COUNT"
echo "  Custom rules:    $CUSTOM_COUNT"
check "At least 1 YARA rule exists" [ "$((COMMUNITY_COUNT + CUSTOM_COUNT))" -gt 0 ]

# ── 3. Generate test binaries ──
echo ""
echo -e "${YELLOW}[3/6] Generating test binaries${NC}"

python3 -c "
import struct

# Benign PE
pe = bytearray(4096)
pe[0:2] = b'MZ'
struct.pack_into('<I', pe, 0x3C, 0x80)
struct.pack_into('<I', pe, 0x80, 0x00004550)
struct.pack_into('<H', pe, 0x84, 0x8664)
struct.pack_into('<H', pe, 0x94, 0xF0)
struct.pack_into('<H', pe, 0x96, 0x22)
struct.pack_into('<H', pe, 0x98, 0x20B)
open('/tmp/benign.exe', 'wb').write(bytes(pe))

# Suspicious PE with injection strings + C2
sus = bytearray(pe)
offset = 0x200
for s in [b'http://evil-c2.com/beacon', b'cmd.exe /c whoami',
          b'VirtualAlloc', b'WriteProcessMemory', b'CreateRemoteThread',
          b'HKEY_LOCAL_MACHINE\x5cSoftware\x5cMicrosoft\x5cWindows\x5cCurrentVersion\x5cRun',
          b'Mozilla/5.0', b'POST /gate.php', b'AES_ENCRYPT']:
    sus[offset:offset+len(s)] = s
    offset += len(s) + 1
open('/tmp/suspicious.exe', 'wb').write(bytes(sus))

# Minimal ELF
elf = bytearray(b'\x7fELF')
elf += b'\x02\x01\x01' + b'\x00' * 9
elf += b'\x02\x00'
elf += struct.pack('<H', 0x3E)
elf += b'\x00' * 256
open('/tmp/test.elf', 'wb').write(bytes(elf))

print('Generated: benign.exe, suspicious.exe, test.elf')
"
check "Test binaries created" test -f /tmp/benign.exe -a -f /tmp/suspicious.exe -a -f /tmp/test.elf

# ── 4. Triage tests ──
echo ""
echo -e "${YELLOW}[4/6] Running triage on test binaries${NC}"

echo ""
echo "  --- benign.exe ---"
uv run 0xrev triage /tmp/benign.exe 2>&1 | grep -E "Risk Score|Risk Level|Route"

echo ""
echo "  --- suspicious.exe ---"
uv run 0xrev triage /tmp/suspicious.exe 2>&1 | grep -E "Risk Score|Risk Level|Route|YARA|Capabilities"

echo ""
echo "  --- test.elf ---"
uv run 0xrev triage /tmp/test.elf 2>&1 | grep -E "Format|Architecture|Risk Score|Route"

check "Benign PE routes skip_benign"    bash -c "uv run 0xrev triage /tmp/benign.exe --format json 2>/dev/null | grep -q skip_benign"
check "Suspicious PE routes full_analysis" bash -c "uv run 0xrev triage /tmp/suspicious.exe --format json 2>/dev/null | grep -q full_analysis"
check "ELF detected as elf format"      bash -c "uv run 0xrev triage /tmp/test.elf --format json 2>/dev/null | grep -q '\"elf\"'"

# ── 5. JSON output schema validation ──
echo ""
echo -e "${YELLOW}[5/6] Validating JSON output schema${NC}"

uv run 0xrev triage /tmp/suspicious.exe --format json 2>/dev/null | python3 -c "
import json, sys
data = json.load(sys.stdin)
required = ['sample', 'risk_score', 'risk_level', 'yara_matches',
            'capa_capabilities', 'extracted_strings', 'route_decision']
missing = [k for k in required if k not in data]
if missing:
    print(f'  Missing fields: {missing}')
    sys.exit(1)
sample_fields = ['sha256', 'md5', 'sha1', 'format', 'arch', 'size_bytes']
missing_sample = [k for k in sample_fields if k not in data['sample']]
if missing_sample:
    print(f'  Missing sample fields: {missing_sample}')
    sys.exit(1)
print(f'  All {len(required)} top-level + {len(sample_fields)} sample fields present')
print(f'  YARA matches: {len(data[\"yara_matches\"])}')
print(f'  Capa caps:    {len(data[\"capa_capabilities\"])}')
print(f'  Strings:      {len(data[\"extracted_strings\"])}')
"
check "JSON schema valid" bash -c "uv run 0xrev triage /tmp/suspicious.exe --format json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); assert \"sha256\" in d[\"sample\"]'"

# ── 6. Test suite ──
echo ""
echo -e "${YELLOW}[6/6] Running pytest${NC}"
uv run pytest tests/ -q --tb=short 2>&1
check "All pytest tests pass" uv run pytest tests/ -q --tb=short

# ── Summary ──
echo ""
echo "========================================"
TOTAL=$((PASS + FAIL))
echo -e "  UAT Results: ${GREEN}${PASS} passed${NC} / ${RED}${FAIL} failed${NC} / ${TOTAL} total"
echo "========================================"
echo ""

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi
