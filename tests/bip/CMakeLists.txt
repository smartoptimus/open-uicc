# SPDX-License-Identifier: CC-BY-SA-4.0

# The card's BIP channel comes with OTA (CONFIG_DISABLE_SMS drops both); the
# OTA keys of the profile are key values
if(NOT CONFIG_DISABLE_SMS AND NOT CONFIG_EXTERNAL_KEY_LOAD)
	ss_add_test(bip_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
