# SPDX-License-Identifier: CC-BY-SA-4.0

# The keys of the profile are key values; MANAGE CHANNEL inside the secure
# channel opens channel 1
if(NOT CONFIG_EXTERNAL_KEY_LOAD AND CONFIG_SS_LCHAN_MAX GREATER_EQUAL 2)
	ss_add_test(sc_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
