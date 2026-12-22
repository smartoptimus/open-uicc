# SPDX-License-Identifier: CC-BY-SA-4.0

# Skipped under CONFIG_EXTERNAL_KEY_LOAD like tests/security
if(NOT CONFIG_EXTERNAL_KEY_LOAD)
	ss_add_test(auth_tuak_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
	target_include_directories(auth_tuak_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
endif()
