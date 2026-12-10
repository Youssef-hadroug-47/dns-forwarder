compile :
	g++ -std=c++20 -o bin/dns-server src/main.cpp
run: bin/dns-server
	bin/dns-server $(args)
