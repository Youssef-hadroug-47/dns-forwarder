#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/types.h>
#include <unistd.h>
#include <span>



void print_bytes(std::span<const std::byte> bytes, size_t len) {
    // Save stream flags so std::hex doesn't affect future prints
    std::ios_base::fmtflags old_flags(std::cout.flags());

    std::cout << std::hex << std::uppercase << std::setfill('0');
    for (int i=0; i<len; i++) {
        std::cout << std::setw(2) << std::to_integer<unsigned int>(bytes[i]) << ' ';
    }
    std::cout << '\n';

    std::cout.flags(old_flags); // Restore original formatting
}

class dnsHeader {
  private :
    uint16_t id;
    uint16_t flags;
    uint16_t QDCOUNT;
    uint16_t ANCOUNT;
    uint16_t NSCOUNT;
    uint16_t ARCOUNT;

  public :
    dnsHeader (uint16_t id, uint16_t flags, uint16_t QDCOUNT, uint16_t ANCOUNT, uint16_t NSCOUNT, uint16_t ARCOUNT):
      id(id), flags(flags), QDCOUNT(QDCOUNT), ANCOUNT(ANCOUNT), NSCOUNT(NSCOUNT), ARCOUNT(ARCOUNT) {}

    static dnsHeader* parseHeader(std::span<const std::byte> buf, int datalen) {
      return new dnsHeader(
            read_u16(buf, 0),
            read_u16(buf, 2),
            read_u16(buf, 4),
            read_u16(buf, 6),
            read_u16(buf, 8),
            read_u16(buf, 10)
        );
    }
  private :
    static uint16_t read_u16 (std::span<const std::byte> buf, size_t offset) {
      return std::to_integer<uint16_t>(buf[offset + 1]) | 
              (std::to_integer<uint16_t>(buf[offset]) << 8);
    }
    uint16_t getLowByte(uint16_t w) {
      return w & 0xff;
    }
    uint16_t getHighByte(uint16_t w) {
      return (w >> 8) & 0xff;
    }

  public:
    bool isQuestion() {
      return !(flags & 1u);
    }

    dnsHeader* clone() {
      return new dnsHeader(this->id, this->flags, this->QDCOUNT, this->ANCOUNT, this->NSCOUNT, this->ARCOUNT);
    }

    void setResponse() {
      flags |= 1u << 15;
    }

    void setId(uint16_t id) {
      this->id = id;
    } 

    void setOPCODE(uint8_t code) {
      code &= 0xfu;
      flags &= ~(0xf << 11);
      flags |= code << 11;
    }
    void setAA(uint8_t code) {
      code &= 1u;
      flags &= ~(1u << 10);
      flags |= code << 10;
    }

    void setTC(uint8_t code) {
      code &= 1u;
      flags &= ~(1u << 9);
      flags |= code << 9;
    }

    void setRD(uint8_t code) {
      code &= 1u;
      flags &= ~(1u << 8);
      flags |= code << 8;
    }

    void setRA(uint8_t code) {
      code &= 1u;
      flags &= ~(1u << 7);
      flags |= code << 7;
    }

    void setZ(uint8_t code) {
      code &= 0b111;
      flags &= ~(0x7 << 4);
      flags |= code << 4;
    }

    void setRCODE(uint8_t code) {
      code &= 0xf;
      flags &= ~(0xf);
      flags |= code;
    }

    void setQDCOUNT(uint16_t code) {
      this->QDCOUNT = code;
    }

    void setANCOUNT(uint16_t code) {
      this->ANCOUNT = code;
    }

    void setNSCOUNT(uint16_t code) {
      this->NSCOUNT = code;
    }

    void setARCOUNT(uint16_t code) {
      this->ARCOUNT = code;
    }

    uint16_t getFlags() {
      return this->flags;
    }

    uint16_t getId() {
      return this->id;
    }

    std::byte* buildHeader() {
      std::byte* header = new std::byte[12];
      header[0] = static_cast<std::byte>(getHighByte(id));
      header[1] = static_cast<std::byte>(getLowByte(id));

      header[2] = static_cast<std::byte>(getHighByte(flags));
      header[3] = static_cast<std::byte>(getLowByte(flags));

      header[4] = static_cast<std::byte>(getHighByte(QDCOUNT));
      header[5] = static_cast<std::byte>(getLowByte(QDCOUNT));
      
      header[6] = static_cast<std::byte>(getHighByte(ANCOUNT));
      header[7] = static_cast<std::byte>(getLowByte(ANCOUNT));
      
      header[8] = static_cast<std::byte>(getHighByte(NSCOUNT));
      header[9] = static_cast<std::byte>(getLowByte(NSCOUNT));
      
      header[10] = static_cast<std::byte>(getHighByte(ARCOUNT));
      header[11] = static_cast<std::byte>(getLowByte(ARCOUNT));
      return header;
    }

};

void __exit() {


}


int main() {
  atexit(__exit);
  // Flush after every std::cout / std::cerr
  std::cout << std::unitbuf;
  std::cerr << std::unitbuf;

  // Disable output buffering
  setbuf(stdout, NULL);

  // You can use print statements as follows for debugging, they'll be visible when running tests.
  std::cout << "Logs from your program will appear here!" << std::endl;

  int udpSocket;
  struct sockaddr_in clientAddress;

  udpSocket = socket(AF_INET, SOCK_DGRAM, 0);
  if (udpSocket == -1) {
     std::cerr << "Socket creation failed: " << strerror(errno) << "..." << std::endl;
     return 1;
  }

  // Since the tester restarts your program quite often, setting REUSE_PORT
  // ensures that we don't run into 'Address already in use' errors
  int reuse = 1;
  if (setsockopt(udpSocket, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse)) < 0) {
     std::cerr << "SO_REUSEPORT failed: " << strerror(errno) << std::endl;
     return 1;
  }

  sockaddr_in serv_addr = { .sin_family = AF_INET,
                           .sin_port = htons(2053),
                           .sin_addr = { htonl(INADDR_LOOPBACK) },
                         };

  if (bind(udpSocket, reinterpret_cast<struct sockaddr*>(&serv_addr), sizeof(serv_addr)) != 0) {
     std::cerr << "Bind failed: " << strerror(errno) << std::endl;
     return 1;
  }

  int bytesRead;
  std::array<std::byte, 512> buffer;
  socklen_t clientAddrLen = sizeof(clientAddress);

  while (true) {
    bytesRead = recvfrom(udpSocket, &buffer, 512, 0, reinterpret_cast<struct sockaddr*>(&clientAddress), &clientAddrLen);
    if (bytesRead == -1) {
       perror("Error receiving data");
       break;
    }

    print_bytes(buffer, bytesRead);

    if (bytesRead < 12) {
       std::cout << "Invalid header section, " << bytesRead << " is not enough"<<  std::endl;
       continue;
    }

    std::cout << "We've received " << bytesRead << std::endl;


    dnsHeader* header = dnsHeader::parseHeader(buffer, bytesRead);

    // if (!header->isQuestion()) {
    //   std::cout << "Invalid header: packet must be a question" << std::endl;
    //   continue;
    // }

    std::cout << "flags " << header->getFlags() << std::endl; 

    dnsHeader* responseHeader = header->clone();
    responseHeader->setResponse();
    responseHeader->setId(1234);
    responseHeader->setOPCODE(0);
    responseHeader->setAA(0);
    responseHeader->setTC(0);
    responseHeader->setRD(0);
    responseHeader->setRA(0);
    responseHeader->setZ(0);
    responseHeader->setRCODE(0);
    responseHeader->setQDCOUNT(0);
    responseHeader->setANCOUNT(0);
    responseHeader->setNSCOUNT(0);
    responseHeader->setARCOUNT(0);

    std::byte* response = new std::byte[bytesRead];
    std::byte* builtHeader = responseHeader->buildHeader();
    memcpy(response, builtHeader, 12);
    memcpy(response+12, buffer.data() + 12, bytesRead - 12);
    
    print_bytes(std::span<const std::byte>{response, static_cast<size_t>(bytesRead)}, bytesRead);

    if (sendto(udpSocket, response, bytesRead, 0, reinterpret_cast<struct sockaddr*>(&clientAddress), sizeof(clientAddress)) == -1) {
       perror("Failed to send response");
    }
    // if (sendto(udpSocket, "\nACK", 5, 0, reinterpret_cast<struct sockaddr*>(&clientAddress), sizeof(clientAddress)) == -1) {
    //    perror("Failed to send response");
    // }
    delete[] response;
    delete header;
    delete builtHeader;
  }

  close(udpSocket);

  return 0;
}
