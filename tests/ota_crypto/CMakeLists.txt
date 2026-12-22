# SPDX-License-Identifier: CC-BY-SA-4.0

# Not with external key loading: there the checksum key comes from the port
if(NOT CONFIG_EXTERNAL_KEY_LOAD)
	ss_add_test(ota_crypto_test LIBS uicc crypto $<$<TARGET_EXISTS:utils>:utils>)
endif()
