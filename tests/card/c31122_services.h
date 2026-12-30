/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The EFs of 3GPP TS 31.102 V17.18.0 clause 4 that shall be present when
 * services are "available" (the first sentence of their clauses), for
 * c31122_efs (t_c31122.c). Each entry: the DF and the file ID (as in
 * c31122_efs.h), the table of the services (U the USIM Service Table, P the
 * ProSe Service Table EF_PST '5F90/4F10', G the 5G ProSe Service Table
 * EF_5G_PROSE_ST '5FF0/4F01' together with USIM service 139), whether one
 * of the services is enough (else all), their number and the services.
 * EF.IMSI and EF.SUPI_NAI (service 130) are checked in t_c31122.c.
 */

{ 0x0000, 0x6F60, 'U', false, 1, { 20 } }, /* PLMNwAcT 4.2.5 */
	{ 0x0000, 0x6F37, 'U', false, 1, { 13 } }, /* ACMmax 4.2.7 */
	{ 0x0000, 0x6F39, 'U', false, 1, { 13 } }, /* ACM 4.2.9 */
	{ 0x0000, 0x6F3E, 'U', false, 1, { 17 } }, /* GID1 4.2.10 */
	{ 0x0000, 0x6F3F, 'U', false, 1, { 18 } }, /* GID2 4.2.11 */
	{ 0x0000, 0x6F46, 'U', false, 1, { 19 } }, /* SPN 4.2.12 */
	{ 0x0000, 0x6F41, 'U', false, 1, { 13 } }, /* PUCT 4.2.13 */
	{ 0x0000, 0x6F45, 'U', false, 1, { 15 } }, /* CBMI 4.2.14 */
	{ 0x0000, 0x6F48, 'U', false, 1, { 29 } }, /* CBMID 4.2.20 */
	{ 0x0000, 0x6F50, 'U', false, 1, { 16 } }, /* CBMIR 4.2.22 */
	{ 0x0000, 0x6F3B, 'U', true, 2, { 2, 89 } }, /* FDN 4.2.24 */
	{ 0x0000, 0x6F3C, 'U', false, 1, { 10 } }, /* SMS 4.2.25 */
	{ 0x0000, 0x6F40, 'U', false, 1, { 21 } }, /* MSISDN 4.2.26 */
	{ 0x0000, 0x6F42, 'U', false, 1, { 12 } }, /* SMSP 4.2.27 */
	{ 0x0000, 0x6F43, 'U', false, 1, { 10 } }, /* SMSS 4.2.28 */
	{ 0x0000, 0x6F49, 'U', true, 2, { 4, 89 } }, /* SDN 4.2.29 */
	{ 0x0000, 0x6F4B, 'U', false, 1, { 3 } }, /* EXT2 4.2.30 */
	{ 0x0000, 0x6F4C, 'U', false, 1, { 5 } }, /* EXT3 4.2.31 */
	{ 0x0000, 0x6F47, 'U', false, 1, { 11 } }, /* SMSR 4.2.32 */
	{ 0x0000, 0x6F80, 'U', false, 1, { 9 } }, /* ICI 4.2.33 */
	{ 0x0000, 0x6F81, 'U', false, 1, { 8 } }, /* OCI 4.2.34 */
	{ 0x0000, 0x6F82, 'U', false, 1, { 9 } }, /* ICT 4.2.35 */
	{ 0x0000, 0x6F83, 'U', false, 1, { 8 } }, /* OCT 4.2.36 */
	{ 0x0000, 0x6F4E, 'U', false, 1, { 44 } }, /* EXT5 4.2.37 */
	{ 0x0000, 0x6F4F, 'U', false, 1, { 14 } }, /* CCP2 4.2.38 */
	{ 0x0000, 0x6FB5, 'U', false, 1, { 24 } }, /* eMLPP 4.2.39 */
	{ 0x0000, 0x6FB6, 'U', false, 1, { 25 } }, /* AaeM 4.2.40 */
	{ 0x0000, 0x6F4D, 'U', false, 1, { 6 } }, /* BDN 4.2.44 */
	{ 0x0000, 0x6F55, 'U', false, 1, { 7 } }, /* EXT4 4.2.45 */
	{ 0x0000, 0x6F58, 'U', false, 1, { 6 } }, /* CMI 4.2.46 */
	{ 0x0000, 0x6F56, 'U', true, 4, { 2, 6, 34, 35 } }, /* EST 4.2.47 */
	{ 0x0000, 0x6F57, 'U', false, 1, { 35 } }, /* ACL 4.2.48 */
	{ 0x0000, 0x6F2C, 'U', false, 1, { 36 } }, /* DCK 4.2.49 */
	{ 0x0000, 0x6F32, 'U', false, 1, { 37 } }, /* CNL 4.2.50 */
	{ 0x0000, 0x6F61, 'U', false, 1, { 42 } }, /* OPLMNwACT 4.2.53 */
	{ 0x0000, 0x6F62, 'U', false, 1, { 43 } }, /* HPLMNwAcT 4.2.54 */
	{ 0x0000, 0x6FC5, 'U', false, 1, { 45 } }, /* PNN 4.2.58 */
	{ 0x0000, 0x6FC6, 'U', false, 1, { 46 } }, /* OPL 4.2.59 */
	{ 0x0000, 0x6FC7, 'U', false, 1, { 47 } }, /* MBDN 4.2.60 */
	{ 0x0000, 0x6FC9, 'U', false, 1, { 47 } }, /* MBI 4.2.62 */
	{ 0x0000, 0x6FCA, 'U', false, 1, { 48 } }, /* MWIS 4.2.63 */
	{ 0x0000, 0x6FCB, 'U', false, 1, { 49 } }, /* CFIS 4.2.64 */
	{ 0x0000, 0x6FCD, 'U', false, 1, { 51 } }, /* SPDI 4.2.66 */
	{ 0x0000, 0x6FCE, 'U', false, 1, { 52 } }, /* MMSN 4.2.67 */
	{ 0x0000, 0x6FCF, 'U', false, 1, { 53 } }, /* EXT8 4.2.68 */
	{ 0x0000, 0x6FD0, 'U', false, 1, { 52 } }, /* MMSICP 4.2.69 */
	{ 0x0000, 0x6FD1, 'U', false, 1, { 52 } }, /* MMSUP 4.2.70 */
	{ 0x0000, 0x6FD2, 'U', false, 2, { 52, 55 } }, /* MMSUCP 4.2.71 */
	{ 0x0000, 0x6FD3, 'U', false, 1, { 56 } }, /* NIA 4.2.72 */
	{ 0x0000, 0x6FB1, 'U', false, 1, { 57 } }, /* VGCS 4.2.73 */
	{ 0x0000, 0x6FB2, 'U', false, 1, { 57 } }, /* VGCSS 4.2.74 */
	{ 0x0000, 0x6FB3, 'U', false, 1, { 58 } }, /* VBS 4.2.75 */
	{ 0x0000, 0x6FB4, 'U', false, 1, { 58 } }, /* VBSS 4.2.76 */
	{ 0x0000, 0x6FD4, 'U', false, 1, { 64 } }, /* VGCSCA 4.2.77 */
	{ 0x0000, 0x6FD5, 'U', false, 1, { 65 } }, /* VBSCA 4.2.78 */
	{ 0x0000, 0x6FD6, 'U', false, 1, { 68 } }, /* GBABP 4.2.79 */
	{ 0x0000, 0x6FD7, 'U', false, 1, { 69 } }, /* MSK 4.2.80 */
	{ 0x0000, 0x6FD8, 'U', false, 1, { 69 } }, /* MUK 4.2.81 */
	{ 0x0000, 0x6FDA, 'U', false, 1, { 68 } }, /* GBANL 4.2.83 */
	{ 0x0000, 0x6FD9, 'U', false, 1, { 71 } }, /* EHPLMN 4.2.84 */
	{ 0x0000, 0x6FDB, 'U', false, 2, { 71, 73 } }, /* EHPLMNPI 4.2.85 */
	{ 0x0000, 0x6FDC, 'U', false, 1, { 74 } }, /* LRPLMNSI 4.2.86 */
	{ 0x0000, 0x6FDD, 'U', false, 2, { 68, 76 } }, /* NAFKCA 4.2.87 */
	{ 0x0000, 0x6FDE, 'U', false, 1, { 78 } }, /* SPNI 4.2.88 */
	{ 0x0000, 0x6FDF, 'U', false, 1, { 79 } }, /* PNNI 4.2.89 */
	{ 0x0000, 0x6FE2, 'U', false, 1, { 80 } }, /* NCP-IP 4.2.90 */
	{ 0x0000, 0x6FE3, 'U', false, 1, { 85 } }, /* EPSLOCI 4.2.91 */
	{ 0x0000, 0x6FE4, 'U', false, 1, { 85 } }, /* EPSNSC 4.2.92 */
	{ 0x0000, 0x6FE8, 'U', false, 1, { 96 } }, /* NASCONFIG 4.2.94 */
	{ 0x0000, 0x6FE7, 'U', false, 1, { 95 } }, /* UICCIARI 4.2.95 */
	{ 0x0000, 0x6FEC, 'U', false, 1, { 97 } }, /* PWS 4.2.96 */
	{ 0x0000, 0x6FF3, 'U', false, 2, { 106, 107 } }, /* ePDGId 4.2.103 */
	{ 0x0000, 0x6FF4, 'U', false, 2, { 106, 107 } }, /* ePDGSelection 4.2.104 */
	{ 0x0000, 0x6FF6, 'U', false, 2, { 111, 110 } }, /* ePDGSelectionEm 4.2.105 */
	{ 0x0000, 0x6FF7, 'U', false, 1, { 114 } }, /* FromPreferred 4.2.106 */
	{ 0x0000, 0x6FFB, 'U', false, 1, { 116 } }, /* TVCONFIG 4.2.108 */
	{ 0x0000, 0x6FF9, 'U', false, 1, { 117 } }, /* 3GPPPSDATAOFF 4.2.109 */
	{ 0x0000, 0x6FFA, 'U', false, 1, { 118 } }, /* 3GPPPSDATAOFFservicelist 4.2.110 */
	{ 0x5F3B, 0x4F20, 'U', false, 1, { 27 } }, /* Kc 4.4.3.1 */
	{ 0x5F3B, 0x4F52, 'U', false, 1, { 27 } }, /* KcGPRS 4.4.3.2 */
	{ 0x5F3B, 0x4F63, 'U', false, 1, { 39 } }, /* CPBCCH 4.4.3.4 */
	{ 0x5F3B, 0x4F64, 'U', false, 1, { 40 } }, /* InvScan 4.4.3.5 */
	{ 0x5F40, 0x4F41, 'U', false, 1, { 59 } }, /* Pseudo 4.4.5.1 */
	{ 0x5F40, 0x4F42, 'U', false, 1, { 60 } }, /* UPLMNWLAN 4.4.5.2 */
	{ 0x5F40, 0x4F43, 'U', false, 1, { 61 } }, /* OPLMNWLAN 4.4.5.3 */
	{ 0x5F40, 0x4F44, 'U', false, 1, { 62 } }, /* UWSIDL 4.4.5.4 */
	{ 0x5F40, 0x4F45, 'U', false, 1, { 63 } }, /* OWSIDL 4.4.5.5 */
	{ 0x5F40, 0x4F46, 'U', false, 1, { 66 } }, /* WRI 4.4.5.6 */
	{ 0x5F40, 0x4F47, 'U', false, 1, { 81 } }, /* HWSIDL 4.4.5.7 */
	{ 0x5F40, 0x4F48, 'U', false, 1, { 82 } }, /* WEHPLMNPI 4.4.5.8 */
	{ 0x5F40, 0x4F49, 'U', false, 1, { 83 } }, /* WHPI 4.4.5.9 */
	{ 0x5F40, 0x4F4A, 'U', false, 1, { 84 } }, /* WLRPLMN 4.4.5.10 */
	{ 0x5F40, 0x4F4B, 'U', false, 1, { 88 } }, /* HPLMNDAI 4.4.5.11 */
	{ 0x5F50, 0x4F81, 'U', false, 1, { 86 } }, /* ACSGL 4.4.6.2 */
	{ 0x5F50, 0x4F82, 'U', false, 1, { 86 } }, /* CSGT 4.4.6.3 */
	{ 0x5F50, 0x4F83, 'U', false, 1, { 86 } }, /* HNBN 4.4.6.4 */
	{ 0x5F50, 0x4F84, 'U', false, 1, { 90 } }, /* OCSGL 4.4.6.5 */
	{ 0x5F50, 0x4F85, 'U', false, 1, { 90 } }, /* OCSGT 4.4.6.6 */
	{ 0x5F50, 0x4F86, 'U', false, 1, { 90 } }, /* OHNBN 4.4.6.7 */
	{ 0x5F90, 0x4F01, 'P', false, 1, { 1 } }, /* PROSE_MON 4.4.8.2 */
	{ 0x5F90, 0x4F02, 'P', false, 1, { 1 } }, /* PROSE_ANN 4.4.8.3 */
	{ 0x5F90, 0x4F03, 'P', false, 1, { 2 } }, /* PROSEFUNC 4.4.8.4 */
	{ 0x5F90, 0x4F04, 'P', false, 1, { 3 } }, /* PROSE_RADIO_COM 4.4.8.5 */
	{ 0x5F90, 0x4F05, 'P', false, 1, { 4 } }, /* PROSE_RADIO_MON 4.4.8.6 */
	{ 0x5F90, 0x4F06, 'P', false, 1, { 5 } }, /* PROSE_RADIO_ANN 4.4.8.7 */
	{ 0x5F90, 0x4F07, 'P', false, 1, { 6 } }, /* PROSE_POLICY 4.4.8.8 */
	{ 0x5F90, 0x4F08, 'P', false, 1, { 3 } }, /* PROSE_PLMN 4.4.8.9 */
	{ 0x5F90, 0x4F09, 'P', false, 1, { 7 } }, /* PROSE_GC 4.4.8.10 */
	{ 0x5F90, 0x4F10, 'U', false, 1, { 101 } }, /* PST 4.4.8.11 */
	{ 0x5F90, 0x4F11, 'P', false, 1, { 8 } }, /* PROSE_UIRC 4.4.8.12 */
	{ 0x5F90, 0x4F12, 'P', false, 1, { 10 } }, /* PROSE_GM_DISCOVERY 4.4.8.12 */
	{ 0x5F90, 0x4F13, 'P', false, 1, { 11 } }, /* PROSE_RELAY 4.4.8.13 */
	{ 0x5F90, 0x4F14, 'P', false, 1, { 11 } }, /* PROSE_RELAY_DISCOVERY 4.4.8.14 */
	{ 0x5FA0, 0x4F01, 'U', false, 1, { 108 } }, /* ACDC_LIST 4.4.9.2 */
	{ 0x5FC0, 0x4F01, 'U', false, 1, { 122 } }, /* 5GS3GPPLOCI 4.4.11.2 */
	{ 0x5FC0, 0x4F02, 'U', false, 1, { 122 } }, /* 5GSN3GPPLOCI 4.4.11.3 */
	{ 0x5FC0, 0x4F03, 'U', false, 1, { 122 } }, /* 5GS3GPPNSC 4.4.11.4 */
	{ 0x5FC0, 0x4F06, 'U', false, 1, { 126 } }, /* UAC_AIC 4.4.11.7 */
	{ 0x5FC0, 0x4F08, 'U', false, 1, { 129 } }, /* OPL5G 4.4.11.9 */
	{ 0x5FC0, 0x4F0A, 'U', false, 1, { 124 } }, /* Routing_Indicator 4.4.11.11 */
	{ 0x5FC0, 0x4F0B, 'U', false, 1, { 132 } }, /* URSP 4.4.11.12 */
	{ 0x5FC0, 0x4F0C, 'U', false, 1, { 135 } }, /* TN3GPPSNN 4.4.11.13 */
	{ 0x5FC0, 0x4F0D, 'U', false, 1, { 137 } }, /* CAG 4.4.11.14 */
	{ 0x5FC0, 0x4F0E, 'U', false, 1, { 138 } }, /* SOR-CMCI 4.4.11.15 */
	{ 0x5FC0, 0x4F0F, 'U', false, 1, { 140 } }, /* DRI 4.4.11.17 */
	{ 0x5FC0, 0x4F10, 'U', false, 1, { 141 } }, /* 5GSEDRX 4.4.11.18 */
	{ 0x5FC0, 0x4F11, 'U', false, 1, { 142 } }, /* 5GNSWO_CONF 4.4.11.19 */
	{ 0x5FC0, 0x4F15, 'U', false, 1, { 144 } }, /* MCHPPLMN 4.4.11.20 */
	{ 0x5FC0, 0x4F16, 'U', false, 1, { 145 } }, /* KAUSF_DERIVATION 4.4.11.21 */
	{ 0x5FE0, 0x4F01, 'U', false, 1, { 143 } }, /* PWS_SNPN 4.4.12.2 */
	{ 0x5FE0, 0x4F02, 'U', false, 1, { 146 } }, /* NID 4.4.12.3 */
	{ 0x5FF0, 0x4F01, 'U', false, 1, { 139 } }, /* 5G_PROSE_ST 4.4.13.2 */
	{ 0x5FF0, 0x4F02, 'G', false, 1, { 1 } }, /* 5G_PROSE_DD 4.4.13.3 */
	{ 0x5FF0, 0x4F03, 'G', false, 1, { 2 } }, /* 5G_PROSE_DC 4.4.13.4 */
	{ 0x5FF0, 0x4F04, 'G', false, 1, { 3 } }, /* 5G_PROSE_U2NRU 4.4.13.5 */
	{ 0x5FF0, 0x4F05, 'G', false, 1, { 4 } }, /* 5G_PROSE_RU 4.4.13.6 */
	{ 0x5FF0, 0x4F06, 'G', false, 1, { 5 } }, /* 5G_PROSE_UIR 4.4.13.7 */
