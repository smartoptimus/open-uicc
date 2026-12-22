# SPDX-License-Identifier: CC-BY-SA-4.0

if(NOT CONFIG_DISABLE_GP)
	ss_add_test(scp03_test LIBS uicc crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
