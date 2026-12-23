# SPDX-License-Identifier: CC-BY-SA-4.0

# Nothing to test with CONFIG_DISABLE_GP; the keys of the profile are key
# values, not names of keys an integrator loads
if(NOT CONFIG_DISABLE_GP AND NOT CONFIG_EXTERNAL_KEY_LOAD)
	ss_add_test(scp02_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
