# SPDX-License-Identifier: CC-BY-SA-4.0

# Only in builds with CONFIG_DISABLE_SMS (see tests/CMakeLists.txt). The
# log goes into the output, which is checked for the reason; the program
# must not link the OTA AES (ciphering, checksums). AES decryption stays: the
# encrypted attributes of EAP-SIM/AKA (uicc_eap.c) need it. SCP03 stays unless
# CONFIG_DISABLE_GP is set as well.
ss_add_test(sms_off_test FILES STDERR NO_OK LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
add_test(NAME sms_off_test_log COMMAND grep -q "SMS is compiled out"
				       ${CMAKE_CURRENT_BINARY_DIR}/sms_off_test.run/sms_off_test.out)
set_tests_properties(sms_off_test PROPERTIES FIXTURES_SETUP sms_off_log)
set_tests_properties(sms_off_test_log PROPERTIES FIXTURES_REQUIRED sms_off_log)
if(CONFIG_DISABLE_GP)
	set(absent "ss_utils_aes_cc_setup|ss_scp03_cmac")
else()
	set(absent "ss_utils_aes_decrypt|ss_utils_aes_cc_setup")
endif()
add_test(NAME sms_off_test_link
	 COMMAND sh -c "nm '$<TARGET_FILE:sms_off_test>' | grep -q 'ss_utils_aes_encrypt$' && ! nm '$<TARGET_FILE:sms_off_test>' | grep -qE '(${absent})$'")
