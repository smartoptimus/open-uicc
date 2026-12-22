# SPDX-License-Identifier: CC-BY-SA-4.0

# Skipped under CONFIG_EXTERNAL_KEY_LOAD like tests/security: MILENAGE's E_K
# goes through the integrator's key loader there.
if(NOT CONFIG_EXTERNAL_KEY_LOAD)
	ss_add_test(crypto_test LIBS milenage crypto uicc storage $<$<TARGET_EXISTS:utils>:utils>)
	target_include_directories(crypto_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
endif()
