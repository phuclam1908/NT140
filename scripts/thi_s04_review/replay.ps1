param(
    [Parameter(Mandatory = $true)] [string] $Pcap,
    [string] $Tshark = 'C:/Program Files/Wireshark/tshark.exe',
    [Parameter(Mandatory = $true)] [string] $Out
)

$ErrorActionPreference = 'Stop'
$expected = '6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8'
if ((Get-FileHash -LiteralPath $Pcap -Algorithm SHA256).Hash.ToLower() -ne $expected) {
    throw 'S04 PCAP SHA-256 mismatch'
}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$TsharkVersion = & $Tshark -v
$TsharkVersion[0] | Set-Content -Encoding UTF8 (Join-Path $Out 'tshark-version.txt')

$filter = 'udp.stream == 8 || (ip.proto == 17 && ip.addr == 147.32.84.165 && ip.addr == 147.32.96.69) || (icmp && ip.addr == 147.32.84.165 && ip.addr == 147.32.96.69)'
$fields = @('frame.number', 'frame.time_epoch', 'frame.cap_len', 'frame.len', 'ip.src',
    'ip.dst', 'ip.proto', 'ip.hdr_len', 'ip.len', 'ip.id', 'ip.flags.mf',
    'ip.frag_offset', 'ip.reassembled_in', 'ip.fragment.count', 'udp.stream',
    'udp.srcport', 'udp.dstport', 'udp.length')
$fieldArgs = foreach ($field in $fields) { '-e'; $field }
$flow = Join-Path $Out 'flow.tsv'
& $Tshark -n -2 -r $Pcap -o ip.defragment:TRUE -Y $filter -T fields -E header=y -E occurrence=f @fieldArgs |
    Set-Content -Encoding UTF8 $flow
if ($LASTEXITCODE) { throw "Flow extraction failed ($LASTEXITCODE)" }

$anchorFilter = 'frame.number in {448,449,450,451,452,464,152652,256154,256155,256169,256476}'
$anchorFields = @('frame.number', 'frame.time_epoch', 'ip.src', 'ip.dst', 'ip.id',
    'ip.flags.mf', 'ip.frag_offset', 'ip.reassembled_in', 'tcp.stream', 'tcp.srcport',
    'tcp.dstport', 'udp.stream', 'udp.srcport', 'udp.dstport', 'udp.length', 'irc.request', 'irc.response')
$anchorArgs = foreach ($field in $anchorFields) { '-e'; $field }
& $Tshark -n -2 -r $Pcap -o ip.defragment:TRUE -Y $anchorFilter -T fields -E header=y @anchorArgs |
    ForEach-Object {
        $redacted = $_ -replace '(?i):[^\s]+ PRIVMSG ', ':<redacted> PRIVMSG ' -replace '(?i)PRIVMSG #[^\s]+', 'PRIVMSG #<redacted>'
        ($redacted -split "`t" | ForEach-Object { if ($_ -eq '') { '-' } else { $_ } }) -join "`t"
    } | Set-Content -Encoding UTF8 (Join-Path $Out 'anchors.tsv')
if ($LASTEXITCODE) { throw "Frame extraction failed ($LASTEXITCODE)" }

python -B (Join-Path $PSScriptRoot 'measure_s04.py') $Pcap $flow |
    Set-Content -Encoding UTF8 (Join-Path $Out 'measurements.json')
if ($LASTEXITCODE) { throw "Independent measurement failed ($LASTEXITCODE)" }
