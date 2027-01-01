# Rule Processing Report

## Output rules

- `clash_full`: actual=1858, target=1800, max=2500; reserved DNS=64; eligible=4044
  - tiers: tier1_eligible=1760, tier1_selected=503, tier2_eligible=2256, tier2_selected=1290, tier3_eligible=28, tier3_selected=1
  - HOST=972, HOST-KEYWORD=15, HOST-SUFFIX=843, IP-CIDR=24, IP6-CIDR=4
- `qx_universal`: actual=1858, target=1800, max=2500; reserved DNS=64; eligible=4044
  - tiers: tier1_eligible=1760, tier1_selected=503, tier2_eligible=2256, tier2_selected=1290, tier3_eligible=28, tier3_selected=1
  - HOST=972, HOST-KEYWORD=15, HOST-SUFFIX=843, IP-CIDR=24, IP6-CIDR=4
- meta_ads exclusive input rules retained: clash_full=188, qx_universal=188
- anti_ad exclusive input rules retained: clash_full=448, qx_universal=448

## Public rankings

- Snapshot 2027-01-01, SHA-256 834c303d9cff3f253ce8bea85a34d60031703528e98526d31d7de89ae601e046
- Tranco top 2000 and ChinaZ top 500. Positions refer to websites, not app usage.
- Ranked registrable domains including aliases: 2351
- Selected by best rank (rule counts, not recall): {'1-100': 440, '101-500': 264, '501-2000': 331, 'unranked/reserved': 823}
- Retained rules supported by multiple source groups: 559

## BlockDNS passthrough

- Normalized source rules: 64
- `clash_full` retained: 64/64
- `qx_universal` retained: 64/64

## Sources

- `privacy`: candidates=39936, parsed=39933, canonical=f8d1fd3c8007cfa4e31a06ae01d2cb407d463f2aba85e10de173dcb7f86009c5
- `adlite`: candidates=38066, parsed=38052, canonical=6331dfe05ef2b38a014872038a62fe5ac265ea46f7e1436f3956965f5c6db66e
- `BlockDNS`: candidates=64, parsed=64, canonical=1b8ab6e4d4fa867761d5ebdf793bb21659c2ef3c25c6b46d1f4edb0c31dd7373
- `meta_ads`: candidates=905, parsed=905, canonical=09c6ced47d2dadeb0ef8115a744ba6429484058f77cdb9d9029d4e42ec75d4f0
- `anti_ad`: candidates=116278, parsed=116276, canonical=86ea252ea62f3f195090be7409fbf7431476a940d07bb4e8ec1e8e363954715f

## Safety rejections

- `keyword_too_short`: 1
- `private_or_reserved_cidr`: 2
- `psl_unknown_suffix`: 9
- `public_suffix_root`: 7
