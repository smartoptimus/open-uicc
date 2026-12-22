# SPDX-License-Identifier: CC-BY-SA-4.0

# Skipped under CONFIG_EXTERNAL_KEY_LOAD like tests/security: MILENAGE then
# calls the integrator's ss_load_key_external(), which CI does not stub here.
if(NOT CONFIG_EXTERNAL_KEY_LOAD)
	ss_add_test(auth_ust_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
	# ss_milenage.h is included relative to src/softsim
	target_include_directories(auth_ust_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
endif()
