# ISO alpha-2 codes grouped using the UN M49 geographic scheme.
# https://unstats.un.org/unsd/methodology/m49/overview/
REGIONS = {
    'africa': frozenset('''
        AO BF BI BJ BW CD CF CG CI CM CV DJ DZ EG EH ER ET GA GH GM GN GQ GW
        IO KE KM LR LS LY MA MG ML MR MU MW MZ NA NE NG RE RW SC SD SH SL SN
        SO SS ST SZ TD TG TN TZ UG YT ZA ZM ZW
    '''.split()),
    'europe': frozenset('''
        AD AL AT AX BA BE BG BY CH CZ DE DK EE ES FI FO FR GB GG GI GR HR HU
        IE IM IS IT JE LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS RU SE SI
        SJ SK SM UA VA XK
    '''.split()),
    'north-america': frozenset('''
        AG AI AW BB BL BM BQ BS BZ CA CR CU CW DM DO GD GL GP GT HN HT JM KN
        KY LC MF MQ MS MX NI PA PM PR SV SX TC TT US VC VG VI
    '''.split()),
    'south-america': frozenset('AR BO BR CL CO EC FK GF GY PE PY SR UY VE'.split()),
    'oceania': frozenset('''
        AS AU CK FJ FM GU KI MH MP NC NF NR NU NZ PF PG PN PW SB TK TO TV UM
        VU WF WS
    '''.split()),
    'central-asia': frozenset('KZ KG TJ TM UZ'.split()),
    'east-asia': frozenset('CN HK JP KP KR MN MO TW'.split()),
    'south-asia': frozenset('AF BD BT IN IR LK MV NP PK'.split()),
    'southeast-asia': frozenset('BN ID KH LA MM MY PH SG TH TL VN'.split()),
    'west-asia': frozenset('AE AM AZ BH CY GE IL IQ JO KW LB OM PS QA SA SY TR YE'.split()),
}
REGIONS['asia'] = frozenset().union(*(codes for name, codes in REGIONS.items() if name.endswith('-asia')))
REGIONS['middle-east'] = frozenset('AE BH EG IL IQ IR JO KW LB OM PS QA SA SY TR YE'.split())
REGIONS['latin-america'] = (
    REGIONS['north-america'] | REGIONS['south-america']
) - frozenset('BM CA GL PM US'.split())
