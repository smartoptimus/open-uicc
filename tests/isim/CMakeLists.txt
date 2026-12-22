# SPDX-License-Identifier: CC-BY-SA-4.0

# Skipped under CONFIG_EXTERNAL_KEY_LOAD like tests/security (AUTHENTICATE uses
# the integrator's key loader there), and it also uses logical channel 1.
if(NOT CONFIG_EXTERNAL_KEY_LOAD AND CONFIG_SS_LCHAN_MAX GREATER_EQUAL 2)
	ss_add_test(isim_test FILES SECRET_LOCKED LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
	# ss_milenage.h is included relative to src/softsim
	target_include_directories(isim_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
endif()
