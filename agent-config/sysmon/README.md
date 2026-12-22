# Sysmon configuration

- Sysmon v15.22 (Microsoft Sysinternals), binary signature verified Valid (Microsoft Windows Publisher)
- Config: SwiftOnSecurity sysmon-config, file sysmonconfig-export.xml, downloaded 2026-12-06
- SHA-256: 055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162
- Install: Sysmon64.exe -accepteula -i sysmonconfig-export.xml
- `sysmonconfig-export.xml` is committed in this folder; confirm its upstream license/attribution before making the repository public. Any change to the config changes the baseline and must be recorded.