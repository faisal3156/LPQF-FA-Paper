#!/bin/bash
# Builds the LPQF-FA device benchmark for the Arm MPS2-AN386 (Cortex-M4) board model, inside a pqm4 checkout.
# Usage: PQM4=/path/to/pqm4 ./build_mps2.sh
# Footprint build (device operations only): EXTRA="-DDEVICE_ONLY -ffunction-sections -fdata-sections" OUT=lpqf_device_only_mps2.elf ./build_mps2.sh
#   (run "make PLATFORM=mps2-an386 elf/crypto_kem_ml-kem-512_m4fspeed_speed.elf" once first)
set -e
D=$(dirname "$(readlink -f "$0")"); cd "${PQM4:?set PQM4 to a clone of https://github.com/mupq/pqm4}"; S=crypto_kem/ml-kem-512/m4fspeed
arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16 -std=gnu99 -Icommon -Imupq/common -O3 -fno-common \
  -DMPS2_AN386 -DMUPQ -DMUPQ_NAMESPACE= -DPQM4 -I$S --specs=nosys.specs \
  -Wl,--wrap=_sbrk -Wl,--wrap=_open -Wl,--wrap=_close -Wl,--wrap=_isatty -Wl,--wrap=_kill -Wl,--wrap=_lseek -Wl,--wrap=_read \
  -Wl,--wrap=_write -Wl,--wrap=_fstat -Wl,--wrap=_getpid -Wl,--no-warn-rwx-segments -ffreestanding -Tobj/ldscript.ld -Lobj -Wl,--gc-sections \
  $EXTRA -o "$D/${OUT:-lpqf_dev_bench_mps2.elf}" "$D/lpqf_dev_bench.c" mupq/common/fips202.c common/keccakf1600.S common/aes.c common/aes-encrypt.S \
  common/aes-keyschedule.S mupq/common/sha2.c common/crypto_hashblocks_sha512.c common/crypto_hashblocks_sha512_inner32.s \
  $S/*.c $S/*.S -Wl,--start-group -lpqm4hal -lm -Wl,--end-group
echo built "$D/${OUT:-lpqf_dev_bench_mps2.elf}"
