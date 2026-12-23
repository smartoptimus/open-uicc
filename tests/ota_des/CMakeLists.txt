# SPDX-License-Identifier: CC-BY-SA-4.0

# Only built with SMS (see tests/CMakeLists.txt); the keys of the profile are
# key values, not names of keys an integrator loads
if(NOT CONFIG_EXTERNAL_KEY_LOAD)
	ss_add_test(ota_des_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
