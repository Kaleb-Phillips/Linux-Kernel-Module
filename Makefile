# Makefile - Build script for the XOR cipher program
#
# This Makefile automates compilation, execution, and cleanup for
# the cipher.c source file.
#
# Author: Kaleb Phillips
# Date: May 6 2025
# Class: UTSA CS-4853-001 Advanced Systems Programming

obj-m += cipher.o

.PHONY: build clean load unload

build:
	ARCH=riscv CROSS_COMPILE=riscv64-linux-gnu- make -C ../../../linux/ modules M=$(shell pwd)

clean:
	ARCH=riscv CROSS_COMPILE=riscv64-linux-gnu- make -C ../../../linux/ clean M=$(shell pwd)

rootfs: build
	rm ../../../rootfs/cipher.ko && echo "y"
	cp cipher.ko ../../../rootfs
	cd ../../../rootfs && find . | cpio -co > ../rootfs.cpio && cd ../linux/
	ARCH=riscv CROSS_COMPILE=riscv64-linux-gnu- make KCONFIG_ALLCONFIG=../module.config
	ARCH=riscv CROSS_COMPILE=riscv64-linux-gnu- make -j $(nproc)

run: rootfs
	qemu-system-riscv64 -machine virt -nographic -no-reboot -net none -kernel ../../../linux/arch/riscv/boot/Image -initrd ../../../rootfs.cpio

load: build
	sudo insmod cipher.ko

unload:
	sudo rmmod cipher
