# SPDX-License-Identifier: CC-BY-SA-4.0

# valgrind does not run sanitized binaries, and ss_utils_aes_decrypt() is
# compiled out without SMS or replaced by the integrator.
find_program(VALGRIND valgrind)
find_path(VALGRIND_INCLUDE valgrind/memcheck.h)
if(VALGRIND AND VALGRIND_INCLUDE AND NOT CONFIG_ENABLE_SANITIZE AND NOT CONFIG_DISABLE_SMS
   AND NOT CONFIG_EXTERNAL_CRYPTO_IMPL AND NOT CONFIG_EXTERNAL_KEY_LOAD)
	add_executable(ct_test ct_test.c)
	target_include_directories(ct_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim ${VALGRIND_INCLUDE})
	target_link_libraries(ct_test PRIVATE milenage crypto uicc storage $<$<TARGET_EXISTS:utils>:utils>)
	add_test(NAME ct_test COMMAND ${VALGRIND} -q --error-exitcode=1 $<TARGET_FILE:ct_test>)
endif()
