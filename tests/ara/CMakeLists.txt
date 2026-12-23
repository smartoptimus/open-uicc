# SPDX-License-Identifier: CC-BY-SA-4.0

# Logical channels 1 and 2; nothing to test with CONFIG_DISABLE_GP; the keys
# of the profile are key values, not names of keys an integrator loads
if(NOT CONFIG_DISABLE_GP AND NOT CONFIG_EXTERNAL_KEY_LOAD AND CONFIG_SS_LCHAN_MAX GREATER_EQUAL 3)
	ss_add_test(ara_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
