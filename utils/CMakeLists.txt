# SPDX-License-Identifier: CC-BY-SA-4.0

# Personalization strings and the default for external keys
set(utils_sources ss_profile.c ss_provision.c)
if(CONFIG_EXTERNAL_KEY_LOAD AND NOT CONFIG_NO_DEFAULT_IMPL)
	list(APPEND utils_sources ss_crypto_extension.c)
endif()
add_library(utils STATIC ${utils_sources})
target_include_directories(utils PUBLIC ${PROJECT_SOURCE_DIR}/include)
