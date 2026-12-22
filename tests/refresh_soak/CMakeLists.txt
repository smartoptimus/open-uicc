# SPDX-License-Identifier: CC-BY-SA-4.0

# REFRESH needs the SMS layer (remote file management)
if(NOT CONFIG_DISABLE_SMS)
	ss_add_test(refresh_soak_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
