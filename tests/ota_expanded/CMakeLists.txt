# SPDX-License-Identifier: CC-BY-SA-4.0

# Only built with SMS (see tests/CMakeLists.txt) and GlobalPlatform (remote
# application management on the ISD); the keys of the profile are key
# values, not names of keys an integrator loads
if(NOT CONFIG_EXTERNAL_KEY_LOAD AND NOT CONFIG_DISABLE_GP)
	ss_add_test(ota_expanded_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
