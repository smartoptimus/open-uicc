# SPDX-License-Identifier: CC-BY-SA-4.0

set(uicc_collection
	access.c
	apdu.c
	btlv_build.c
	btlv_parse.c
	ctlv.c
	command.c
	df_name.c
	fcp.c
	file.c
	fs.c
	fs_chg.c
	fs_utils.c
	uicc_lchan.c
	sfi.c
	sms.c
	sw.c
	softsim.c
	tlv8.c
	uicc_2g.c
	uicc_admin.c
	uicc_btlv_file.c
	uicc_auth.c
	uicc_auth_odd.c
	uicc_csim.c
	uicc_csim_3gpd.c
	uicc_csim_lists.c
	uicc_csim_mms.c
	uicc_csim_puzl.c
	uicc_csim_services.c
	uicc_csim_otasp.c
	uicc_eap.c
	uicc_gba.c
	uicc_lke.c
	uicc_mbms.c
	uicc_vgcs.c
	uicc_sc.c
	uicc_suci.c
	uicc_term_cap.c
	uicc_cat.c
	uicc_sms_rx.c
	uicc_sms_tx.c
	uicc_remote_cmd.c
	bip.c
	cattp.c
	scp81.c
	tls.c
	ota_keyset.c
	uicc_file_ops.c
	uicc_pin.c
	uicc_refresh.c
	utils.c
	utils_ota.c
	proactive.c
	uicc_suspend.c
	scp03.c
	scp02.c
	applet.c
	ara.c
	cat_re.c
	fileview.c
	gp_isd.c
	gp_casd.c
	gp_ecc.c
	gp_scp11.c
)

# Drop the SMS subsystem entirely so its code and data leave the library. OTA
# only ever arrives over SMS and REFRESH is only fed by OTA, so they go with it.
if(CONFIG_DISABLE_SMS)
	list(REMOVE_ITEM uicc_collection sms.c uicc_sms_rx.c uicc_sms_tx.c uicc_remote_cmd.c bip.c cattp.c scp81.c tls.c utils_ota.c
					 fs_chg.c uicc_refresh.c)
endif()

# Drop card applications, the GlobalPlatform ISD and SCP03; SELECT by DF name
# then only finds ADFs, and applet.h of the public API has no implementation.
if(CONFIG_DISABLE_GP)
	list(REMOVE_ITEM uicc_collection applet.c ara.c gp_isd.c gp_casd.c gp_ecc.c gp_scp11.c scp03.c scp02.c fileview.c scp81.c tls.c)
endif()

# Add log.c to get fcp_test working with CTest. It has otherwise been removed from the
# uicc_collection to allow users to implement log.c themselves by default.
if(BUILD_TESTING)
	set(uicc_collection ${uicc_collection} log.c)
	add_compile_definitions(CONFIG_USE_LOGS)
endif()

# Combine UICC with or without testing required files
add_library(uicc STATIC ${uicc_collection})

target_include_directories(uicc
	PUBLIC
		${PROJECT_SOURCE_DIR}/include
	PRIVATE
		${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/../
)

# PIN and AUTHENTICATE compare secrets in constant time, SCP03 uses AES
target_link_libraries(uicc PUBLIC crypto)

# Without the default implementations the host provides ss_utils_random()
# (crypto.h); SUSPEND UICC checks whether it did.
if(CONFIG_NO_DEFAULT_IMPL)
	target_compile_definitions(uicc PRIVATE SS_RANDOM_FROM_HOST)
endif()
