#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <cstring>
#include <stdexcept>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/types.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <span>
#include <vector>
#include <string>

#define HEADER_SIZE 12
#define PACKET_MAX_SIZE 512

enum RECORD_TYPES {
  A=1,
};

std::vector<std::byte> resolveDN(std::vector<std::string> names) {
  std::vector<std::byte> tempo = {std::byte{0x8},std::byte{0x8},std::byte{0x8},std::byte{0x8}};
  return tempo;
}
template <typename T>
void append_be(std::vector<std::byte>& buf, T value) {
  for (size_t i = sizeof(T); i>0 ;i--)
    buf.push_back(static_cast<std::byte>((value >> (8 * (i-1))) & 0xff));
}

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

void pretty_print_query(std::span<const std::byte> packet, size_t len) {
  
  std::cout << "=============" << "HEADER" << "===============" << std::endl;
  print_bytes(packet, HEADER_SIZE);

}

class DnsHeader {
  private :
    uint16_t id;
    uint16_t flags;
    uint16_t QDCOUNT;
    uint16_t ANCOUNT;
    uint16_t NSCOUNT;
    uint16_t ARCOUNT;

  public :
    DnsHeader (uint16_t id, uint16_t flags, uint16_t QDCOUNT, uint16_t ANCOUNT, uint16_t NSCOUNT, uint16_t ARCOUNT):
      id(id), flags(flags), QDCOUNT(QDCOUNT), ANCOUNT(ANCOUNT), NSCOUNT(NSCOUNT), ARCOUNT(ARCOUNT) {}

    static DnsHeader* parseHeader(std::span<const std::byte> buf) {
      return new DnsHeader(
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

    DnsHeader* clone() {
      return new DnsHeader(this->id, this->flags, this->QDCOUNT, this->ANCOUNT, this->NSCOUNT, this->ARCOUNT);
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

    uint16_t getQDCOUNT(){
      return this->QDCOUNT;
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


class DnsQuestion {
  private:
    std::vector<std::byte> raw;
    size_t size;
    std::vector<std::byte> labelSeq;
    std::vector<std::string> name;
    uint16_t type;
    uint16_t _class;

  public:

    DnsQuestion(std::vector<std::byte> raw, std::vector<std::string> name, uint16_t type, uint16_t _class):
        raw(raw), name(name), type(type), _class(_class){
          this->size = raw.size();
          labelSeq.assign(raw.begin(), raw.end() - 4);
        }

    static DnsQuestion* parseQuestion(std::span<const std::byte> pool, size_t offset, size_t left) {
      size_t buffer_size = left;
      std::span<const std::byte> buffer = pool.subspan(offset, left);
      if (buffer_size <= 0) return nullptr;

      std::vector<std::string> names = {};
      size_t readBytes = parseLabels(names, pool, offset, left);

      if (left < readBytes + 4)
        throw std::out_of_range("Truncated label in buffer");

      std::span<const std::byte> typeSpan = buffer.subspan(readBytes, 2);
      uint16_t type = std::to_integer<uint16_t>(typeSpan[0]) << 8 | std::to_integer<uint16_t>(typeSpan[1]) ;

      std::span<const std::byte> classSpan = buffer.subspan(readBytes + 2, 2);
      uint16_t _class = std::to_integer<uint16_t>(classSpan[0]) << 8 | std::to_integer<uint16_t>(classSpan[1]);


      
      std::span parsedQuestion{buffer.subspan(0, readBytes + 4)};
      std::vector<std::byte> raw(parsedQuestion.begin(), parsedQuestion.end());
      std::span s{buffer.subspan(0, readBytes)};
      std::vector<std::byte> labelSeq(s.begin(), s.end());
      return new DnsQuestion(raw, names, type, _class);
    }

    void print() {
      std::cout << "labels: " ;
      for (std::string s: this->name)
        std::cout << s << " ";
      std::cout << std::endl;

      std::cout << "Type: " << this->type << ", Class: " << this->_class << std::endl; 
      
    }

    std::vector<std::byte> getLabels() {
      return this->labelSeq;
    }

    std::vector<std::string> getNames() {
      return this->name;
    }

    std::vector<std::byte> getRaw() {
      return this->raw;
    }

    size_t getSize() {
      return this->size;
    }

    uint16_t getType () {
      return this->type;
    }

    uint16_t getClass() {
      return this->_class;
    }

  private:
    static std::span<const std::byte> getDN(std::span<const std::byte> buffer, size_t offset) {
      size_t counter = offset;
      size_t buffer_size = buffer.size();
      while(counter < buffer_size) {
        if (!std::to_integer<uint8_t>(buffer[counter]) ) {
          return buffer.subspan(offset, counter - offset);
        }
        counter++;
      }
      throw std::logic_error("Invalid Pointer: out of scope");
    }
    static size_t parseLabels(std::vector<std::string>& name, std::span<const std::byte> pool, size_t offset, size_t size) {

      std::span<const std::byte> buffer = pool.subspan(offset, size);
      
      if (!size) return -1;
      size_t i = 0;
      size_t len;
      while (i < size) {
        len = std::to_integer<size_t>(buffer[i]);
        if ((0xC0 & len) == 0xC0) {
          // is_pointer 
          uint16_t offset = ( ~0xC0 & len ) << 8 | std::to_integer<uint8_t>(buffer[++i]);
          std::span<const std::byte> dn = getDN(pool, offset);
          size_t counter = 0;
          while ( counter < dn.size()) {
            len = std::to_integer<size_t>(dn[counter]);
            counter++;
            auto label = dn.subspan(counter, len);
            name.emplace_back(reinterpret_cast<const char*>(label.data()), len);
            counter += len;
          }
          return ++i;
        }
        i++;
        if (len == 0) return i;
        if (i + len > size){
          throw std::out_of_range("Truncated label in buffer");
        }
        auto label = buffer.subspan(i, len);
        name.emplace_back(reinterpret_cast<const char*>(label.data()), label.size());
        i += len;
      }
      throw std::out_of_range("Missing null terminator");
    }
};

class DnsQuestionList {
  private:
    std::vector<DnsQuestion> questions;
    size_t size;
    std::span<const std::byte> raw;
  public:
    DnsQuestionList(std::vector<DnsQuestion> questions, std::span<const std::byte> raw): questions(questions), raw(raw) {}

    static DnsQuestionList* parseQuestions(std::span<std::byte>&& buffer, size_t nbrQuestions) {
      size_t buffer_size = buffer.size();
      if (!buffer_size) return nullptr;
      std::vector<DnsQuestion> qsts;
      size_t offset = HEADER_SIZE;
      size_t left = buffer_size;

      for (int i=0; i<nbrQuestions; i++) {
        DnsQuestion* question = DnsQuestion::parseQuestion(buffer, offset, left);
        if (question == nullptr) return new DnsQuestionList(qsts, {});
        offset += question->getSize();
        left = buffer_size - offset;
        
        qsts.push_back(*question);
      }
      return new DnsQuestionList(qsts, buffer.subspan(HEADER_SIZE, offset - HEADER_SIZE));
    }

    void addQuestion(DnsQuestion question) {
      this->questions.push_back(question);
      this->size ++;
    }
    void removeQuestion() {
      this->questions.pop_back();
      this->size --;
    }
    DnsQuestion* getQuestion(size_t index) {
      return &this->questions[index];
    }
    size_t getNbrQuestions() {
      return this->size;
    }
    std::span<const std::byte> getRaw() {
      return this->raw;
    }
    size_t getSize() {
      return this->raw.size();
    }
};

class ResourceRecord {
  private:
    std::vector<std::byte> labelSeq;
    std::vector<std::string> labels;
    uint16_t Type;
    uint16_t Class;
    uint32_t TTL;
    uint16_t RDLength;
    std::vector<std::byte> RDATA;

  private: 

  public:
    ResourceRecord(std::vector<std::byte> labelSeq, std::vector<std::string> labels, uint16_t Type, uint16_t Class, uint32_t TTL, std::vector<std::byte> RDATA):
      labelSeq(labelSeq), labels(labels), Type(Type), Class(Class), TTL(TTL), RDATA(RDATA){
        this->RDLength = RDATA.size();
      }

    std::vector<std::byte> buildRR() {
      const auto name_bytes = std::as_bytes(std::span{labelSeq});
      const auto rdata_bytes = std::as_bytes(std::span{RDATA});
      const size_t total_size = getSize();
      std::vector<std::byte> RR;
      RR.reserve(total_size);
      RR.insert(RR.end(), name_bytes.begin(), name_bytes.end());
      append_be(RR, Type);
      append_be(RR, Class);
      append_be(RR, TTL);
      append_be(RR, RDLength);
      RR.insert(RR.end(), rdata_bytes.begin(), rdata_bytes.end());
      return RR;
    }

    size_t getSize() {
      const size_t labelSeq_size = static_cast<size_t>(labelSeq.size());
      return 
        labelSeq_size + sizeof(Type) + sizeof(Class) + sizeof(TTL) + sizeof(RDLength) + RDLength; 
    }
};

class DnsAnswer {
  private:
    std::vector<ResourceRecord> RRs;
  
  public:
    std::vector<std::byte> buildAnswer() {
      std::vector<std::byte> answer_sequence;
      for (ResourceRecord RR : RRs) {
        std::vector<std::byte> resource_record = RR.buildRR();
        answer_sequence.insert(answer_sequence.end(), resource_record.begin(), resource_record.end());
      }
      return answer_sequence;
    }

    std::vector<ResourceRecord> getRRs() {
      return this->RRs;
    }

    size_t getSize() {
      size_t bytes_size = 0;
      for (ResourceRecord RR: RRs)
        bytes_size += RR.getSize();
      return bytes_size;
    }

    void addRR(ResourceRecord* rr){
      this->RRs.push_back(*rr);
    }
};


void __exit() {}


int main(int argc, char* argv[]) {
  bool is_forwarder = false;
  if (argc == 2 && std::string(argv[1]) == "--forwarder")  {
    is_forwarder = true;
  } else if (argc != 1) {
    std::cerr << "Invalid argument(s)" << std::endl;
    exit(1);
  }
  atexit(__exit);
  // Flush after every std::cout / std::cerr
  std::cout << std::unitbuf;
  std::cerr << std::unitbuf;

  // Disable output buffering
  setbuf(stdout, NULL);

  // You can use print statements as follows for debugging, they'll be visible when running tests.
  std::cout << "Logs from your program will appear here!" << std::endl;

  int resolverSock;
  struct sockaddr_in clientAddress;

  resolverSock = socket(AF_INET, SOCK_DGRAM, 0);
  if (resolverSock == -1) {
     std::cerr << "Socket creation failed: " << strerror(errno) << "..." << std::endl;
     return 1;
  }

  // Since the tester restarts your program quite often, setting REUSE_PORT
  // ensures that we don't run into 'Address already in use' errors
  int reuse = 1;
  if (setsockopt(resolverSock, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse)) < 0) {
     std::cerr << "SO_REUSEPORT failed: " << strerror(errno) << std::endl;
     return 1;
  }

  sockaddr_in serv_addr = { .sin_family = AF_INET,
                           .sin_port = htons(53),
                           .sin_addr = { htonl(INADDR_LOOPBACK) },
                         };

  if (bind(resolverSock, reinterpret_cast<struct sockaddr*>(&serv_addr), sizeof(serv_addr)) != 0) {
     std::cerr << "Bind failed: " << strerror(errno) << std::endl;
     return 1;
  }

  int bytesRead;
  std::array<std::byte, PACKET_MAX_SIZE> buffer;
  socklen_t clientAddrLen = sizeof(clientAddress);


  while (true) {
    bytesRead = recvfrom(resolverSock, &buffer, PACKET_MAX_SIZE, 0, reinterpret_cast<struct sockaddr*>(&clientAddress), &clientAddrLen);
    if (bytesRead == -1) {
       perror("Error receiving data");
       continue;
    }

    std::cout << "We've received " << bytesRead << std::endl;
    std::cout << "Packet :" << std::endl;

    if (bytesRead < 12) {
       print_bytes(buffer, bytesRead);
       std::cout << "Invalid header section, " << bytesRead << " is not enough"<<  std::endl;
       continue;
    }

    std::cout << "=============>" << "HEADER" << "<===============" << std::endl;
    print_bytes(buffer, HEADER_SIZE);


    DnsHeader* headerStruct = DnsHeader::parseHeader(buffer);
    size_t nbrQuestions = headerStruct->getQDCOUNT();
    DnsQuestionList* questions = DnsQuestionList::parseQuestions(buffer, nbrQuestions);

    for (int i=0; i<nbrQuestions; i++) {
      std::cout << "Question n°" << i+1 << " :" << std::endl;
      DnsQuestion* question = questions->getQuestion(i);
      print_bytes(question->getRaw(), question->getSize());
    }

    
    std::vector<std::byte> response;
    if (!is_forwarder) {

      DnsAnswer* answerStruct = new DnsAnswer();
      for (size_t i=0; i<nbrQuestions ;i++) {

        DnsQuestion* question = questions->getQuestion(i);

        question->print();

        int query_type = question->getType();
        ResourceRecord* RR = nullptr;

        std::vector<std::byte> IP = resolveDN(question->getNames());

        switch (query_type) {
          case A :
            RR = new ResourceRecord(question->getLabels(), question->getNames(), A, question->getClass(), 102, IP);
            answerStruct->addRR(RR);
            break;
          default:
            break;
        }
      }
      
      std::vector<std::byte> answer = answerStruct->buildAnswer();


      DnsHeader* responseHeaderStruct = headerStruct->clone();
      responseHeaderStruct->setResponse();
      responseHeaderStruct->setOPCODE(0);
      responseHeaderStruct->setAA(0);
      responseHeaderStruct->setTC(0);
      responseHeaderStruct->setRD(1);
      responseHeaderStruct->setRA(1);
      responseHeaderStruct->setZ(0);
      responseHeaderStruct->setRCODE(0);
      responseHeaderStruct->setQDCOUNT(nbrQuestions);
      responseHeaderStruct->setANCOUNT(answerStruct->getRRs().size());
      responseHeaderStruct->setNSCOUNT(0);
      responseHeaderStruct->setARCOUNT(0);
      std::byte* responseHeader = responseHeaderStruct->buildHeader();
      delete responseHeaderStruct;

      size_t total_size = HEADER_SIZE + answerStruct->getSize() + questions->getSize();
      response.reserve(total_size);

      std::span<const std::byte> byteQuestion = questions->getRaw();

      std::cout << "header:" << std::endl;
      print_bytes(std::span{responseHeader, HEADER_SIZE}, HEADER_SIZE);
      response.insert(response.end(), responseHeader, responseHeader + HEADER_SIZE);
      std::cout << "question:" << std::endl;
      print_bytes(byteQuestion, questions->getSize());
      response.insert(response.end(), byteQuestion.begin(), byteQuestion.end());
      std::cout << "answer:" << std::endl;
      print_bytes(answer, answer.size());
      response.insert(response.end(), answer.begin(), answer.end());
    } else {
      size_t cloudflareSock = socket(AF_INET, SOCK_DGRAM, 0);

      struct in_addr addr;
      std::string cloudflare_ipv4 = "1.1.1.1";
      if (inet_pton(AF_INET, cloudflare_ipv4.data(), &addr) != 1) {
        std::cerr << "ip casting from char* to in_addr_t failed" << strerror(errno) << std::endl;
        return 2;
      }

      sockaddr_in cloudflareServer = {
        .sin_family = AF_INET,
        .sin_port = htons(53),
        .sin_addr = addr ,
      };

      if (connect(cloudflareSock, reinterpret_cast<struct sockaddr*>(&cloudflareServer), sizeof(cloudflareServer)) == -1) {
        std::cerr << "failed to connect to cloudflare server" << strerror(errno) << std::endl;
        return 3;
      } 

      if (sendto(cloudflareSock, buffer.data(), bytesRead, 0, reinterpret_cast<struct sockaddr*>(&cloudflareServer), sizeof(cloudflareServer)) == -1) {
        perror("failed to send request to cloudflare server");
        continue;
      }

      std::array<std::byte, PACKET_MAX_SIZE> cloudflareResponse;
      socklen_t cloudflareAddrLen = sizeof(cloudflareServer);
      
      size_t bytesReadFromCloudflareServer = 
        recvfrom(cloudflareSock, &cloudflareResponse, PACKET_MAX_SIZE, 0, reinterpret_cast<struct sockaddr*>(&cloudflareServer), &cloudflareAddrLen);

      if (bytesReadFromCloudflareServer == -1) {
         perror("Error receiving data");
         continue;
      }

      response.assign(cloudflareResponse.begin(), cloudflareResponse.begin() + bytesReadFromCloudflareServer);
    }

    std::cout << "response:" << std::endl;
    print_bytes(response, response.size());
    

    if (sendto(resolverSock, response.data(), response.size(), 0, reinterpret_cast<struct sockaddr*>(&clientAddress), sizeof(clientAddress)) == -1) {
       perror("Failed to send response");
    }
    delete headerStruct;
  }

  close(resolverSock);
  return 0;
}
