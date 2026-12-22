# SPDX-License-Identifier: CC-BY-SA-4.0

# glibc (malloc_usable_size) and the system heap; external key loading keeps
# the keys out of the profile
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CONFIG_USE_SYSTEM_HEAP AND NOT CONFIG_EXTERNAL_KEY_LOAD)
	ss_add_test(secret_scrub_test FILES NO_OK LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>
		    -Wl,--wrap=free)
endif()
