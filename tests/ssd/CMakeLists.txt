# SPDX-License-Identifier: CC-BY-SA-4.0

# Logical channel 1; nothing to test with CONFIG_DISABLE_GP; the keys of the
# profile are key values, not names of keys an integrator loads
if(NOT CONFIG_DISABLE_GP AND NOT CONFIG_EXTERNAL_KEY_LOAD AND CONFIG_SS_LCHAN_MAX GREATER_EQUAL 2)
	ss_add_test(ssd_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
	target_include_directories(ssd_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
endif()
