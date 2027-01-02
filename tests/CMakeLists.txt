# SPDX-License-Identifier: CC-BY-SA-4.0

# Tests: unit tests (one program each, checked against a transcript), the
# card tests (tests/card, also for physical cards), the APDU scripts and the
# fuzz targets.

enable_testing()

# ss_add_test(<name> [FILES] [STDERR] [NO_OK] [SECRET_LOCKED] [LIBS <lib>...]
#             [SOURCES <file>...])
#
# Builds <name>.c (and SOURCES) and runs it in its own directory <name>.run,
# with a fresh copy of files/ there if FILES is given. What it prints (with
# STDERR also its error output) must be <name>.ok, unless NO_OK; the checks
# in the program are assert()s, which stay on (-UNDEBUG). SECRET_LOCKED adds
# <name>_locked, built with SS_TEST_SECRET_READ_NEVER: the program then makes
# the secret files unreadable first (secret_lock.h) and must print the same.
function(ss_add_test name)
	cmake_parse_arguments(ARG "FILES;STDERR;NO_OK;SECRET_LOCKED" "" "LIBS;SOURCES" ${ARGN})
	ss_test_program(${name} ${name} ${ARGN})
	if(ARG_SECRET_LOCKED)
		ss_test_program(${name}_locked ${name} ${ARGN})
		target_compile_definitions(${name}_locked PRIVATE SS_TEST_SECRET_READ_NEVER)
		target_include_directories(${name}_locked PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
	endif()
endfunction()

# One program <target> from <source>.c, compared with <source>.ok
function(ss_test_program target source)
	cmake_parse_arguments(ARG "FILES;STDERR;NO_OK;SECRET_LOCKED" "" "LIBS;SOURCES" ${ARGN})
	add_executable(${target} ${source}.c ${ARG_SOURCES})
	target_include_directories(${target} PRIVATE ${PROJECT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/include)
	target_link_libraries(${target} PRIVATE ${ARG_LIBS})
	target_compile_options(${target} PRIVATE -UNDEBUG)
	set(run "rm -rf ${target}.run && mkdir ${target}.run && cd ${target}.run")
	if(ARG_FILES)
		string(APPEND run " && cp -R '${PROJECT_SOURCE_DIR}/files' .")
	endif()
	string(APPEND run " && '$<TARGET_FILE:${target}>' > ${target}.out")
	if(ARG_STDERR)
		string(APPEND run " 2>&1")
	endif()
	string(APPEND run " || { cat ${target}.out; exit 1; }")
	if(NOT ARG_NO_OK)
		string(APPEND run " && diff -u --strip-trailing-cr '${CMAKE_CURRENT_SOURCE_DIR}/${source}.ok' ${target}.out")
	endif()
	add_test(NAME ${target} COMMAND sh -c "${run}")
endfunction()

# Codecs and layers below the commands
foreach(dir base core crypto pkcrypto ct ecies tuak fs_unit storage_rw storage_faults storage_tx cat_core refresh_soak)
	add_subdirectory(${dir})
endforeach()

# Commands and applications
foreach(dir admin applet ara atr auth_consts csim eap gba sc gsm linked_ef ruim jcvm auth_tuak auth_xor cat_re fileview auth_ust btlv_file cyclic dispatch get_identity isim isim_keys lchan lifecycle
	    pin_tearing scp02 scp03 se_access secret_access secret_scrub security ssd casd scp11 suspend_state term_cap bip scp81)
	add_subdirectory(${dir})
endforeach()

# SMS and OTA, or the build without them
if(NOT CONFIG_DISABLE_SMS)
	foreach(dir ota_crypto ota_des ota_expanded ota_security ota_spi sms_codec usat_events)
		add_subdirectory(${dir})
	endforeach()
else()
	add_subdirectory(sms_off)
endif()

# Personalization (utils)
add_subdirectory(profile)

# The card tests and the APDU scripts
add_subdirectory(card)
add_subdirectory(scripts)

# The test profile: files/ is what profile/perso.apdu makes of the blank
# card, in the process and (with pcscd and vpcd) over PC/SC
if(TARGET uicc-test)
	set(perso "rm -rf perso.out && sh '${PROJECT_SOURCE_DIR}/profile/build.sh' '${PROJECT_BINARY_DIR}' perso.out")
	string(APPEND perso " > perso.log && diff -r perso.out '${PROJECT_SOURCE_DIR}/files'")
	add_test(NAME profile_perso COMMAND sh -c "${perso}")
	if(SS_HAVE_PCSC AND TARGET softsim)
		set(perso "rm -rf perso_pcsc.out && sh '${PROJECT_SOURCE_DIR}/profile/build.sh' --pcsc")
		string(APPEND perso " '${PROJECT_BINARY_DIR}' perso_pcsc.out > perso_pcsc.log")
		string(APPEND perso " && diff -r perso_pcsc.out '${PROJECT_SOURCE_DIR}/files'")
		add_test(NAME profile_perso_pcsc COMMAND sh -c "${perso}; rc=$?; [ $rc = 77 ] && exit 77; exit $rc")
		set_tests_properties(profile_perso_pcsc PROPERTIES SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
	endif()
endif()

# The example card of profile/examples: perso.apdu, private-network.apdu,
# lock.apdu; the card tests with its description, then its known AKA answers
if(TARGET uicc-test)
	set(ex "rm -rf example.out && sh '${PROJECT_SOURCE_DIR}/profile/build.sh' '${PROJECT_BINARY_DIR}' example.out")
	string(APPEND ex " '${PROJECT_SOURCE_DIR}/profile/perso.apdu'")
	string(APPEND ex " '${PROJECT_SOURCE_DIR}/profile/examples/private-network.apdu'")
	string(APPEND ex " '${PROJECT_SOURCE_DIR}/profile/lock.apdu' > example.log")
	string(APPEND ex " && rm -rf example.run && cp -R example.out example.run")
	string(APPEND ex " && '$<TARGET_FILE:uicc-test>' --card sim:example.run")
	string(APPEND ex " --conf '${PROJECT_SOURCE_DIR}/profile/examples/private-network.conf'")
	string(APPEND ex " --set 'lchans=${SS_CARD_LCHANS}' --set 'features=${SS_CARD_FEATURES}' --modify --destructive")
	string(APPEND ex " && rm -rf example.run && cp -R example.out example.run")
	string(APPEND ex " && '$<TARGET_FILE:uicc-test>' --card sim:example.run")
	string(APPEND ex " --conf '${PROJECT_SOURCE_DIR}/profile/examples/private-network.conf'")
	string(APPEND ex " '${PROJECT_SOURCE_DIR}/profile/examples/private-network-aka.apdu'")
	add_test(NAME profile_example COMMAND sh -c "${ex}")

	# the test card of ETSI TS 102 230-2 (profile/examples/ts102230.apdu):
	# the files of its clause 4.5.2.2, then its tests (suite c102230)
	set(t230 "rm -rf ts102230.out && sh '${PROJECT_SOURCE_DIR}/profile/build.sh' '${PROJECT_BINARY_DIR}' ts102230.out")
	string(APPEND t230 " '${PROJECT_SOURCE_DIR}/profile/perso.apdu'")
	string(APPEND t230 " '${PROJECT_SOURCE_DIR}/profile/examples/ts102230.apdu'")
	string(APPEND t230 " '${PROJECT_SOURCE_DIR}/profile/lock.apdu' > ts102230.log")
	string(APPEND t230 " && rm -rf ts102230.run && cp -R ts102230.out ts102230.run")
	string(APPEND t230 " && '$<TARGET_FILE:uicc-test>' --card sim:ts102230.run")
	string(APPEND t230 " --conf '${PROJECT_SOURCE_DIR}/profile/examples/ts102230.conf'")
	string(APPEND t230 " --set 'lchans=${SS_CARD_LCHANS}' --set 'features=${SS_CARD_FEATURES}' --modify --destructive c102230")
	add_test(NAME profile_ts102230 COMMAND sh -c "${t230}")

	# a card with USIM service n°130 and neither EF.IMSI nor EF.SUPI_NAI:
	# c31122/c31122_efs has to fail on EF.SUPI_NAI
	set(nosupi "rm -rf c31122_no_supi.out && sh '${PROJECT_SOURCE_DIR}/profile/build.sh' '${PROJECT_BINARY_DIR}' c31122_no_supi.out")
	string(APPEND nosupi " '${PROJECT_SOURCE_DIR}/profile/perso.apdu'")
	string(APPEND nosupi " '${PROJECT_SOURCE_DIR}/tests/card/c31122_no_supi.apdu'")
	string(APPEND nosupi " '${PROJECT_SOURCE_DIR}/profile/lock.apdu' > c31122_no_supi.log")
	string(APPEND nosupi " && rm -rf c31122_no_supi.run && cp -R c31122_no_supi.out c31122_no_supi.run")
	string(APPEND nosupi " && { '$<TARGET_FILE:uicc-test>' --card sim:c31122_no_supi.run")
	string(APPEND nosupi " --conf '${PROJECT_SOURCE_DIR}/tests/card/profiles/softsim.conf' c31122/c31122_efs; true; }")
	add_test(NAME card_c31122_no_supi COMMAND sh -c "${nosupi}")
	set_tests_properties(card_c31122_no_supi PROPERTIES PASS_REGULAR_EXPRESSION
		"FAILED [^ ]*t_c31122.c:[0-9]+: EF[.]SUPI_NAI 5FC0/4F09: !must")

	# the handset test card of profile/examples: the script made by
	# handset-test.py, the card tests with its description, then its checks
	set(ht "rm -rf handset.out && sh '${PROJECT_SOURCE_DIR}/profile/build.sh' '${PROJECT_BINARY_DIR}' handset.out")
	string(APPEND ht " '${PROJECT_SOURCE_DIR}/profile/perso.apdu'")
	string(APPEND ht " '${PROJECT_SOURCE_DIR}/profile/examples/handset-test.apdu'")
	string(APPEND ht " '${PROJECT_SOURCE_DIR}/profile/lock.apdu' > handset.log")
	string(APPEND ht " && rm -rf handset.run && cp -R handset.out handset.run")
	string(APPEND ht " && '$<TARGET_FILE:uicc-test>' --card sim:handset.run")
	string(APPEND ht " --conf '${PROJECT_SOURCE_DIR}/profile/examples/handset-test.conf'")
	string(APPEND ht " --set 'lchans=${SS_CARD_LCHANS}' --set 'features=${SS_CARD_FEATURES}' --modify --destructive")
	string(APPEND ht " && rm -rf handset.run && cp -R handset.out handset.run")
	string(APPEND ht " && '$<TARGET_FILE:uicc-test>' --card sim:handset.run")
	string(APPEND ht " --conf '${PROJECT_SOURCE_DIR}/profile/examples/handset-test.conf'")
	string(APPEND ht " --set 'lchans=${SS_CARD_LCHANS}' --set 'features=${SS_CARD_FEATURES}'")
	string(APPEND ht " '${PROJECT_SOURCE_DIR}/profile/examples/handset-test-check.apdu'")
	string(APPEND ht " '${PROJECT_SOURCE_DIR}/profile/examples/handset-test-ara.apdu'")
	# the script is the output of the generator
	string(APPEND ht " && python3 '${PROJECT_SOURCE_DIR}/profile/examples/handset-test.py'")
	string(APPEND ht " | diff -u '${PROJECT_SOURCE_DIR}/profile/examples/handset-test.apdu' -")
	add_test(NAME profile_handset COMMAND sh -c "${ht}")
endif()

# The test area scripts of 3GPP TS 31.048 Annex E on the card of
# profile/examples/ts31048.apdu: skipped without the specification in
# specs/docs (specs/fetch.sh 31.048), whose scripts are not in the repository
# (and in the builds with OTA, GlobalPlatform and the Java Card VM, which the
# expected results assume)
if(TARGET uicc-test AND NOT CONFIG_DISABLE_SMS AND NOT CONFIG_DISABLE_GP AND NOT CONFIG_DISABLE_JCVM)
	add_test(NAME ts31048 COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/ts31048/run.sh" "${PROJECT_BINARY_DIR}")
	set_tests_properties(ts31048 PROPERTIES SKIP_RETURN_CODE 77)
endif()

# The profile tree: FCPs, sizes, SFI tables, access rule references
find_package(Python3 COMPONENTS Interpreter)

# Master image and the cards made from it (utils/image.py, profile/README.md)
if(TARGET uicc-test AND Python3_FOUND)
	add_test(NAME profile_clone COMMAND sh ${PROJECT_SOURCE_DIR}/tests/clone/clone_test.sh
		${PROJECT_SOURCE_DIR} ${PROJECT_BINARY_DIR}
		--set "lchans=${SS_CARD_LCHANS}" --set "features=${SS_CARD_FEATURES}")
endif()
# c102230 with --modify puts back the test files the card had and leaves a
# card with only some of them alone (tests/card/check_restore.py)
if(TARGET uicc-test AND Python3_FOUND)
	set(rst "rm -rf restore.out && sh '${PROJECT_SOURCE_DIR}/profile/build.sh' '${PROJECT_BINARY_DIR}' restore.out")
	string(APPEND rst " '${PROJECT_SOURCE_DIR}/profile/perso.apdu'")
	string(APPEND rst " '${PROJECT_SOURCE_DIR}/profile/examples/ts102230.apdu'")
	string(APPEND rst " '${PROJECT_SOURCE_DIR}/profile/lock.apdu' > restore.log")
	string(APPEND rst " && '${Python3_EXECUTABLE}' -I '${PROJECT_SOURCE_DIR}/tests/card/check_restore.py'")
	string(APPEND rst " '$<TARGET_FILE:uicc-test>' restore.out")
	string(APPEND rst " '${PROJECT_SOURCE_DIR}/profile/examples/ts102230.conf' .")
	string(APPEND rst " --set 'lchans=${SS_CARD_LCHANS}' --set 'features=${SS_CARD_FEATURES}'")
	add_test(NAME card_c102230_restore COMMAND sh -c "${rst}")
endif()
if(Python3_FOUND)
	add_test(NAME profile_tree_check COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/utils/tree.py check)
	add_test(NAME specs_catalog COMMAND ${Python3_EXECUTABLE} -I ${PROJECT_SOURCE_DIR}/tests/specs/check_catalog.py
		${PROJECT_SOURCE_DIR})
endif()

if(CONFIG_BUILD_FUZZERS)
	add_subdirectory(fuzz)
endif()
