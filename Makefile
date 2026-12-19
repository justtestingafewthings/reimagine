CC=clang

CFLAGS= -O2 -c -pipe -Wall -Wno-multichar -Wno-unused-function -Wno-pointer-to-int-cast -Wno-int-conversion -Wno-int-to-pointer-cast -std=c99

OBJECTS= main.o helper.o image3.o util.o kcache.o aes.o des.o sha.o asr.o container.o

AS32 ?= arm-none-eabi-as
OC32 ?= arm-none-eabi-objcopy
AS32FLAGS ?= -march=armv6t2
PAYLOADS= 24kpwn_s5l8920 24kpwn_s5l8720
SROMS= s5l8920 s5l8720

reimagine: $(OBJECTS)
	$(CC) $(OBJECTS) -o reimagine $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) $<

main.o container.o: container.h
asr.o container.o: asr.h
asr.o des.o: des.h
asr.o sha.o container.o: sha.h
container.o: payloads/24kpwn_s5l8920.h payloads/24kpwn_s5l8920_srom.h payloads/24kpwn_s5l8720_srom.h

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
	rm -f *.o reimagine payloads/*.o
