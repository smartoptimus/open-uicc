# SPDX-License-Identifier: CC-BY-SA-4.0

# uicc-test: the card tests, for this library (sim:<dir>) and for cards in a
# PC/SC reader (pcsc[:<reader>]) when libpcsclite is found. Not with external
# key loading, where the keys are not in the profile.
if(CONFIG_EXTERNAL_KEY_LOAD)
	return()
endif()
add_executable(uicc-test runner.c card.c suites.c t_files.c t_pin.c t_aka.c t_chan.c t_suci.c t_ota.c t_misc.c t_ara.c t_eap.c t_csim.c t_ruim.c t_gsm.c t_javacard.c t_ssd.c t_scp81.c t_bip.c t_c31122.c t_c51017.c t_c102230.c gp.c script.c)
target_include_directories(uicc-test PRIVATE ${PROJECT_SOURCE_DIR}/include ${PROJECT_SOURCE_DIR}/src/softsim
						     ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(uicc-test PRIVATE uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
if(NOT CONFIG_DISABLE_JCVM)
	target_link_libraries(uicc-test PRIVATE jcvm)
	target_compile_definitions(uicc-test PRIVATE HAVE_JCVM)
endif()

find_package(PkgConfig QUIET)
if(PKG_CONFIG_FOUND)
	pkg_check_modules(PCSC QUIET libpcsclite)
endif()
set(SS_HAVE_PCSC ${PCSC_FOUND} PARENT_SCOPE)
if(PCSC_FOUND)
	target_compile_definitions(uicc-test PRIVATE HAVE_PCSC)
	target_include_directories(uicc-test PRIVATE ${PCSC_INCLUDE_DIRS})
	target_link_libraries(uicc-test PRIVATE ${PCSC_LIBRARIES})
endif()

# The description of the test profile, adjusted to this build
math(EXPR lchans "${CONFIG_SS_LCHAN_MAX} - 1")
set(features "usim 5gs suci eap csim ruim gsm")
if(NOT CONFIG_DISABLE_SMS)
	string(APPEND features " ota ota3des expanded ota_usim chain_reset bip")
endif()
if(NOT CONFIG_DISABLE_GP)
	string(APPEND features " gp ssd")
	if(lchans GREATER 0)
		string(APPEND features " aram")
	endif()
	if(NOT CONFIG_DISABLE_SMS)
		string(APPEND features " ram scp81")
	endif()
	if(NOT CONFIG_DISABLE_JCVM)
		string(APPEND features " javacard")
	endif()
endif()
if(lchans GREATER 0)
	string(APPEND features " lchan")
endif()
if(NOT CONFIG_DISABLE_SUSPEND)
	string(APPEND features " suspend")
endif()
set(SS_CARD_LCHANS ${lchans} PARENT_SCOPE)
set(SS_CARD_FEATURES ${features} PARENT_SCOPE)
set(run "rm -rf card_test.run && mkdir card_test.run && cd card_test.run && cp -R '${PROJECT_SOURCE_DIR}/files' .")
string(APPEND run " && '$<TARGET_FILE:uicc-test>' --card sim:files --conf '${CMAKE_CURRENT_SOURCE_DIR}/profiles/softsim.conf'")
string(APPEND run " --set 'lchans=${lchans}' --set 'features=${features}' --modify --destructive")
add_test(NAME card_test COMMAND sh -c "${run}")

# The same tests over PC/SC with the softsim program as the card (pcscd and
# vsmartcard-vpcd needed, else skipped); RUN_SERIAL: one vpcd reader
if(PCSC_FOUND AND TARGET softsim)
	add_test(NAME card_test_pcsc COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/run-pcsc.sh ${PROJECT_BINARY_DIR}
						--set lchans=${lchans} --set features=${features} --modify)
	set_tests_properties(card_test_pcsc PROPERTIES SKIP_RETURN_CODE 77 RUN_SERIAL TRUE DEPENDS card_test)
endif()
