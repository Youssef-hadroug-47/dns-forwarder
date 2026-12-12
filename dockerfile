FROM ubuntu:24.04 AS build
RUN apt update && apt install -y software-properties-common \
    && add-apt-repository ppa:ubuntu-toolchain-r/ppa && apt update
RUN apt install -y build-essential gcc-14 g++-14 cmake
RUN update-alternatives --install /usr/bin/gcc gcc /usr/bin/gcc-14 14 \
    && update-alternatives --install /usr/bin/g++ g++ /usr/bin/g++-14 14
COPY src/ /usr/dnServer/src/ 
COPY Makefile /usr/dnServer/
WORKDIR /usr/dnServer
RUN make compile

FROM ubuntu:24.04 AS runtime
COPY --from=build /usr/dnServer/bin/dns-server /usr/local/bin/dns-server
CMD ["dns-server", "--forwarder"]

