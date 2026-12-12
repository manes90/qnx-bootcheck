# Bukti SDP asli — 12 Des 2026

Terbukti (log di folder ini):
- qcc SDP 8.0 jalan, target gcc_ntoaarch64le + gcc_ntox86_64 (01-toolchain.txt).
  Catatan: lisensi teraktivasi di /root/.qnx/license, qcc membaca $HOME/.qnx —
  file lisensi disalin ke ~/.qnx/license agar terbaca.
- hello.c tercompile aarch64 (ELF ARM aarch64, interpreter ldqnx-64.so.2)
  dan x86_64 (02-compile.txt).
- mkifs membangun IFS x86_64 asli 2.416.708 B dari qemu-x86.build
  (startup-x86 + procnto-smp-instr + libc.so.6 + ksh + hello).
- qnx-bootcheck inspect --md5 --script pada IFS asli: header x86_64,
  kedua checksum OK, 11 entri, script terdecode (04-inspect.txt).
- Cross-check dumpifs SDP: entri/ukuran sama persis (05-dumpifs.txt).
- inspect juga lolos pada ifs.bin mkqnximage (106 entri, checksum OK,
  07-inspect-mkqnx-ifs.txt).

Belum terbukti jujur:
- Boot QEMU sampai shell/hello belum tembus di VM ini (TCG tanpa KVM):
  QNX Boot Loader mulai dan memuat IFS (titik-titik) lalu macet
  (06-boot-qemu.txt, 10-boot-pc.txt); jalur UEFI/OVMF tidak menemukan
  ESP (09-boot-efi-kernel.txt); GRUB multiboot: tidak ada header
  multiboot di IFS (08-boot-grub.txt).
- aarch64: SDP dasar tidak memuat startup-qemu-virt (paket BSP
  terpisah), mkqnximage aarch64 gagal di file itu. Compile aarch64
  terbukti, boot aarch64 belum.
