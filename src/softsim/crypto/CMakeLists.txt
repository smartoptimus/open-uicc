# SPDX-License-Identifier: CC-BY-SA-4.0

add_library(crypto
	STATIC
		ss_aes.c
		ss_aes_modes.c
		ss_aes_dec.c
		ss_sha256.c
		ss_sha1.c
		ss_bn.c
		ss_md5.c
		ss_tls_prf.c
		ss_fe.c
		ss_x25519.c
		ss_p256.c
		ss_keccak.c
		ss_des.c
		ss_mpi.c
		ss_hash.c
		ss_seed.c
		ss_ecp.c
		ss_curves.c
		ss_ecdsa.c
		ss_ec2m.c
		ss_ed.c
		ss_rsa.c
		ss_sm2.c
		ss_sm4.c
		# MILENAGE's E_K calls ss_utils_aes_encrypt in every build
		../uicc/utils_aes.c
		../uicc/utils_des.c
)

target_include_directories(crypto
	PUBLIC
		${PROJECT_SOURCE_DIR}/include
	PRIVATE
		${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/..
)
