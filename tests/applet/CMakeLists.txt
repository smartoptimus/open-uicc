# SPDX-License-Identifier: CC-BY-SA-4.0

# Uses logical channel 1; nothing to test with CONFIG_DISABLE_GP
if(NOT CONFIG_DISABLE_GP AND CONFIG_SS_LCHAN_MAX GREATER_EQUAL 2)
	ss_add_test(applet_test FILES SECRET_LOCKED LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
	# crypto/ss_aes.h is included relative to src/softsim
	target_include_directories(applet_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
endif()
