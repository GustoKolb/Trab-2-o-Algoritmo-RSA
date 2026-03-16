
all: tasks

tasks: tasks.c lib.o
	gcc tasks.c -o tasks lib.o -lcrypto

lib.o: lib.c
	gcc -c lib.c
clean:
	rm -f tasks *.o

run:
	./tasks
