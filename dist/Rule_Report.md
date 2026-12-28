# Rule Processing Report

## Output rules

- `clash_full`: actual=1857, target=1800, max=2500; reserved DNS=64; eligible=4041
  - tiers: tier1_eligible=1759, tier1_selected=502, tier2_eligible=2254, tier2_selected=1290, tier3_eligible=28, tier3_selected=1
  - HOST=971, HOST-KEYWORD=15, HOST-SUFFIX=843, IP-CIDR=24, IP6-CIDR=4
- `qx_universal`: actual=1857, target=1800, max=2500; reserved DNS=64; eligible=4041
  - tiers: tier1_eligible=1759, tier1_selected=502, tier2_eligible=2254, tier2_selected=1290, tier3_eligible=28, tier3_selected=1
  - HOST=971, HOST-KEYWORD=15, HOST-SUFFIX=843, IP-CIDR=24, IP6-CIDR=4
- meta_ads exclusive input rules retained: clash_full=186, qx_universal=186
- anti_ad exclusive input rules retained: clash_full=448, qx_universal=448

## Public rankings

- Snapshot 2026-12-28, SHA-256 708f588de296bfc9f7975d72c8807e662da9af786492450ba014d9fbdb4e5eef
- Tranco top 2000 and ChinaZ top 500. Positions refer to websites, not app usage.
- Ranked registrable domains including aliases: 2355
- Selected by best rank (rule counts, not recall): {'1-100': 438, '101-500': 264, '501-2000': 333, 'unranked/reserved': 822}
- Retained rules supported by multiple source groups: 562

## BlockDNS passthrough

- Normalized source rules: 64
- `clash_full` retained: 64/64
- `qx_universal` retained: 64/64

## Sources

- `privacy`: candidates=39936, parsed=39933, canonical=f8d1fd3c8007cfa4e31a06ae01d2cb407d463f2aba85e10de173dcb7f86009c5
- `adlite`: candidates=38066, parsed=38052, canonical=6331dfe05ef2b38a014872038a62fe5ac265ea46f7e1436f3956965f5c6db66e
- `BlockDNS`: candidates=64, parsed=64, canonical=1b8ab6e4d4fa867761d5ebdf793bb21659c2ef3c25c6b46d1f4edb0c31dd7373
- `meta_ads`: candidates=916, parsed=916, canonical=19f43474ff9794257b1c34f888ad661017ffc7a04d85fa7144cdd11a4274953b
- `anti_ad`: candidates=113042, parsed=113040, canonical=c687d57c468d96a684a5c4600c60cdac25685e64141a243f630e6a21630eb532

## Safety rejections

- `keyword_too_short`: 1
- `private_or_reserved_cidr`: 2
- `psl_unknown_suffix`: 9
- `public_suffix_root`: 7
