# SPDX-License-Identifier: CC-BY-SA-4.0

# Skipped under CONFIG_EXTERNAL_KEY_LOAD for the same reason as tests/key_scrub:
# AES (and with it MILENAGE) then calls the integrator's ss_load_key_external(),
# which CI only stubs into three specific test binaries.
if(NOT CONFIG_EXTERNAL_KEY_LOAD)
	ss_add_test(security_test FILES SECRET_LOCKED LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
	# ss_milenage.h is included relative to src/softsim
	target_include_directories(security_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
endif()
