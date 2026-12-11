---------------------------------------------------------------------------
-- AETHRA-SEC - Snort 3 sensor configuration (Kali / Debian Snort 3.x)
--
-- The Snort 3 counterpart of ../snort.wsl.conf (Snort 2). It loads the
-- distribution's stock snort.lua unchanged and then applies only what
-- AETHRA-SEC needs:
--
--   * HOME_NET               the monitored lab subnet
--   * checksum_eval = none   (was: config checksum_mode: none) - NIC offload
--                            makes locally-sent packets look corrupt
--   * port_scan              (was: sfportscan, sense_level medium) - gid 122
--   * local rules            aethra-local.rules, + the gid 122 stubs so
--                            port_scan events are actually alerted
--   * event_filter           (was: "threshold: type both" inside the rules -
--                            Snort 3 removed that rule option)
--   * alert_json             one JSON object per line, with the fields the
--                            AETHRA-SEC parser reads (msg and addresses are
--                            NOT in Snort 3's default field list)
--
-- Installed to /etc/snort/aethra.lua by install.sh. Test with:
--     snort -T -c /etc/snort/aethra.lua
---------------------------------------------------------------------------

AETHRA_HOME_NET = '192.168.100.0/24'

-- Stock configuration (defines stream, inspectors, default_variables, ...)
include '/etc/snort/snort.lua'

-- Monitored network ---------------------------------------------------------
HOME_NET = AETHRA_HOME_NET
default_variables.nets.HOME_NET = AETHRA_HOME_NET
default_variables.nets.EXTERNAL_NET = 'any'

network = { checksum_eval = 'none' }

-- Port scan detection (sfportscan equivalent) -------------------------------
port_scan = default_med_port_scan
port_scan.protos = 'all'
port_scan.scan_types = 'all'
port_scan.watch_ip = AETHRA_HOME_NET

-- Rules ---------------------------------------------------------------------
ips =
{
    enable_builtin_rules = false,
    variables = default_variables,
    include = '/etc/snort/rules/aethra-local.rules',
}

-- "threshold: type both" from the Snort 2 rules, expressed the Snort 3 way.
event_filter =
{
    { gid = 1, sid = 1000006, type = 'both', track = 'by_src', count = 20,  seconds = 5 },
    { gid = 1, sid = 1000007, type = 'both', track = 'by_src', count = 30,  seconds = 5 },
    { gid = 1, sid = 1000008, type = 'both', track = 'by_src', count = 300, seconds = 5 },
    { gid = 1, sid = 1000009, type = 'both', track = 'by_src', count = 20,  seconds = 5 },
    { gid = 1, sid = 1000010, type = 'both', track = 'by_src', count = 20,  seconds = 5 },
}

-- Output: /var/log/snort/alert_json.txt, tailed by AETHRA-SEC (file transport)
alert_json =
{
    file = true,
    limit = 50,   -- MB per file before rollover; the transport follows rotation
    fields = 'seconds msg gid sid rev class priority proto src_addr src_port dst_addr dst_port iface action',
}
