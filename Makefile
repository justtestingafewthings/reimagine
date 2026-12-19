CC=clang

DEFS= -DLODEPNG_NO_COMPILE_CPP -DLODEPNG_NO_COMPILE_DISK
CFLAGS= -O2 -c -pipe -Wall -std=c99 -MMD -MP $(DEFS)
VENDOR_CFLAGS= -O2 -c -pipe -w -std=c99 -MMD -MP $(DEFS) -Ivendor -Ivendor/bearssl/inc -Ivendor/bearssl/src

OBJECTS= main.o helper.o lzss.o aes.o des.o sha.o asr.o container.o \
	common.o rawdump.o cli.o codec.o der.o dt.o ibootim.o img3.o img4.o img4edit.o keys.o nor.o plist.o verify.o
VENDOR_OBJECTS= $(patsubst %.c,%.o,$(wildcard vendor/*.c vendor/lzfse/*.c vendor/bearssl/src/*.c))

AS32 ?= arm-none-eabi-as
OC32 ?= arm-none-eabi-objcopy
AS32FLAGS ?= -march=armv6t2
PAYLOADS= 24kpwn_s5l8920 24kpwn_s5l8720
SROMS= s5l8920 s5l8720

reimagine: $(OBJECTS) $(VENDOR_OBJECTS)
	$(CC) $(OBJECTS) $(VENDOR_OBJECTS) -o reimagine $(LDFLAGS)

vendor/%.o: vendor/%.c
	$(CC) $(VENDOR_CFLAGS) $< -o $@

%.o: %.c
	$(CC) $(CFLAGS) $< -o $@

-include $(OBJECTS:.o=.d) $(VENDOR_OBJECTS:.o=.d)

.PHONY: check
check: reimagine
	sh tests/check.sh ./reimagine

.PHONY: payloads
payloads:
	@for name in $(PAYLOADS); do \
	  [ -f payloads/$$name.S ] || continue; \
	  $(AS32) $(AS32FLAGS) -o payloads/$$name.o payloads/$$name.S && \
	  $(OC32) -O binary -j .text payloads/$$name.o payloads/$$name.bin && \
	  rm -f payloads/$$name.o && \
	  xxd -i -C -n payload_$$name payloads/$$name.bin \
	    | sed 's/^unsigned char/static const unsigned char/; s/^unsigned int/static const unsigned int/' \
	    > payloads/$$name.h && \
	  echo "rebuilt payloads/$$name.{bin,h}"; \
	done
	@for soc in $(SROMS); do \
	  [ -f payloads/24kpwn_$${soc}_srom.bin ] || continue; \
	  xxd -i -C -n srom_24kpwn_$$soc payloads/24kpwn_$${soc}_srom.bin \
	    | sed 's/^unsigned char/static const unsigned char/; s/^unsigned int/static const unsigned int/' \
	    > payloads/24kpwn_$${soc}_srom.h && \
	  echo "rebuilt payloads/24kpwn_$${soc}_srom.h"; \
	done

clean:
	rm -f $(OBJECTS) $(VENDOR_OBJECTS) $(OBJECTS:.o=.d) $(VENDOR_OBJECTS:.o=.d) reimagine payloads/*.o
