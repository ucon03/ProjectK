// 10개의 패킷을 수집하여 링크 계층 프레임의 패킷 길이, 소스/목적지 주소와 상위 계층이 사용하는 프로토콜을 출력하는 프로그램

#include <iostream> // C++의 입출력 라이브러리, 컴파일 타임에 타입 안정성을 높일 수 있음
#include <pcap.h>
#include <string> // C와 달리 문자열을 유연하게 다룰 수 있음


#ifndef u_char
typedef unsigned char u_char;
typedef unsigned short u_short;
typedef unsigned int u_int;
#endif

// 이더넷 프레임의 헤더를 분석하기 위한 구조체 선언
struct EthernetHeader {
  u_char dest[6];
  u_char src[6];
  u_short type;
};

//IP 데이터그램의 헤더를 분석하기 위한 구조체 선언
struct IPHeader {
  u_char ver_IHL;
  u_char TOS;
  u_short Tot_len;
  u_short Id;
  u_short Flags_FO;
  u_char TTL;
  u_char Protocol;
  u_short Checksum;
  struct in_addr src;
  struct in_addr dst;
};

//TCP 세그먼트 헤더를 분석하기 위한 구조체 선언
struct TCPHeader {
  u_short src_port;
  u_short dst_port;
  u_int SeqNum;
  u_int AckNum;
  u_short len_reserve_flags;
  u_short window_size;
  u_short Checksum;
  u_short Urgent_Pointer;
};

//수집한 패킷을 분석하는 로직을 따로 모듈화함
 void analyze_packet(
  const u_char *packet //이 함수가 전달받을 파라미터 정의
){
  if(packet){
    std::cout << ">>>캡쳐 성공!<<<" << std::endl;

    // packet을 단순 바이트 포인터에서 구조체 포인터 변수로 강제 형변환(casting)
    struct EthernetHeader *eth =(struct EthernetHeader *)packet;

    //1. 목적지 MAC 주소 출력
    printf("Dst MAC: %02X:%02X:%02X:%02X:%02X:%02X \n", 
      eth -> dest[0], eth -> dest[1], eth -> dest[2],
      eth -> dest[3], eth -> dest[4], eth -> dest [5]);

    //2. 출발지 MAC 주소 출력
    printf("Src MAC:%02X:%02X:%02X:%02X:%02X:%02X \n",
    eth -> src[0], eth ->src[1],eth ->src[2],
    eth ->src[3],eth ->src[4],eth ->src[5]);

    printf("\n");
    //3. 상위 계층 프로토콜 출력
    //네트워크 바이트 오더는 Big Edian으로 저장되지만, ARM CPU 등은 Little Edian으로 바이트를 저장하기 때문에 ntohs라는 메서드로 바이트 저장 순서를 변경해줘야함
    u_short NetProtocol = ntohs(eth -> type);
    printf("Network Protocol: 0x%04X", NetProtocol);

    if(NetProtocol == 0x0800) {
      printf("(IPv4)\n");
      //주소 계산을 정확하게 하기 위해 packet 변수를 u_char형으로 형변환을 해줌
      u_char *IP_Header = (u_char *) packet;
      //IP 헤더의 시작 지점 주소 계산
      IP_Header = IP_Header + sizeof(struct EthernetHeader);

      //packet에 대해 IP 헤더 구조체 포인터 변수로 강제 형변환
      struct IPHeader *ip =(struct IPHeader *)IP_Header;
      std::string src_address = inet_ntoa(ip -> src);
      std::string dst_address = inet_ntoa(ip -> dst);
      
      //구조체 변수를 통해 소스/목적지 IP 주소 출력
      std::cout << "IP Source Address = "<< src_address << std::endl;
      std::cout << "IP Destination Address = " << dst_address << std::endl;
      printf("\n");
      // Protocol 필드가 6이면 TCP 프로토콜이라는 뜻임(UDP는 17, ICMP는 1)
      if(ip -> Protocol == 6){
      
      printf("TCP\n");

        //ver_IHL에서 IHL의 정보만 추출
      u_char temp = ip -> ver_IHL;
      u_char IP_len = temp & 0x0F;
      IP_len *= 4;

      //TCP 헤더의 시작 위치 계산
      u_char *TCP_Header = IP_Header + IP_len;

     
    
      //TCP_Header를 TCP 헤더 구조체 변수로 강제 형변환
      struct TCPHeader *TCP = (struct TCPHeader *)TCP_Header;

      //paylaod 시작 위치 계산
      
      u_char TCP_len = ntohs(TCP -> len_reserve_flags) >> 12; // len_reverse_flags에서 상위 4비트 길이 정보만 추출
      TCP_len *= 4; // X4 연산을 해줘야함
      u_char *Payload = TCP_Header + TCP_len; //payload의 시작 위치 = TCP 헤더 시작 위치 + TCP 헤더 길이
      
      u_int payload_len = ntohs(ip -> Tot_len) - IP_len - TCP_len; //payload 길이 = ip 데이터 그램의 총 길이 - ip 헤더 길이 - TCP 헤더 길이

      if(payload_len > 0){
        printf("Paylaod Data detected : %d bytes\n", payload_len);
        printf(" Data(Hex): ");

        //payload의 길이가 16바이트가 넘어서면 16바이트로 제한
        int effective_payload_len = (payload_len < 16) ? payload_len : 16;
        for(int i=0; i< effective_payload_len; i++){
          printf("%02X",Payload[i]); 
        }
        printf("\n");

      }else{
        printf("[No payload data]\n");
      }


      //구조체 변수를 통해 소스/목적지 포트번호 출력, 포트번호도 Big Edian이기 때문에 Little Edian으로 변환
      std::cout << "TCP Source Port = " << ntohs(TCP -> src_port) << std::endl;
      std::cout << "TCP Destination Port = " << ntohs(TCP -> dst_port) << std::endl;
      
      
      
      }
      

    }
    else if(NetProtocol == 0x0806) printf("(ARP)\n");
    else printf("(Unknown)\n");
  

  } else{
    std::cout << "패킷을 놓쳤습니다" << std::endl;
  }
}

//pcap_loop의 파라미터로 사용될 메서드다. 파라미터는 정해진 시그니처 대로 선언하여야한다.
void packet_handler(
  u_char *user,
  const struct pcap_pkthdr *header,
  const u_char *packet
){
  printf("\n패킷 길이: %d\n",header -> len);
  analyze_packet(packet);
  printf("\n");
}

int main(){
  //1. 준비물 챙기기

  //에러 메시지를 담을 변수, PCAP_ERRBUF_SIZE는 PCAP에서 제공하는 에러 메시지의 크기(일반적으로 256바이트)
  char errbuf[PCAP_ERRBUF_SIZE];

  //pcap_if_t는 네트워크 인터페이스(랜카드)의 정보를 담는 구조체임. 장치에서 사용되는 네트워크 인터페이스들의 장치에 대한 정보를 담음
  //interfaces는 네트워크 인터페이스 목록(리스트)를 가리키는 포인터 변수 
  pcap_if_t *interfaces, *temp;

  //2. 내 컴퓨터의 랜카드 찾기
  //pcap_findalldevs(argument1,argument2) --> OS에게 내 컴퓨터의 모든 네트워크 인터페이스를 찾도록 지시하는 함수이다. 성공하면 0, 실패하면 -1을 반환한다.
  if(pcap_findalldevs(&interfaces, errbuf) == -1){
    std::cerr << "장치 검색 실패:" << errbuf << std::endl;
    return -1;
  }
  // 랜카드의 목록을 성공적으로 찾았을 때, 네트워크 목록의 가장 첫번째 노드를 "임시로" temp에 저장
  temp = interfaces;

  // 네트워크 인터페이스의 정보들 중에 "name"에 대한 정보를 저장
  std::string dev_name = temp -> name;
  std::cout << "[타켓 장치]:" << dev_name << std::endl;

  //3. 네트워크 패킷 수집(선택한 네트워크 인터페이스를 통해)
  //pcap_open_live: 선택한 장치를 실시간 캡쳐 모드로 연다. 이 함수가 성공해야 handle이라는 제어권을 얻을 수 있음
  pcap_t *handle = pcap_open_live(
    dev_name.c_str(), //C++ 스타일의 장치 이름을 C 스타일의 문자열로 변환
    BUFSIZ, //스냅샷 길이, 패킷을 얼만큼 잘라서 가져올지 결정(보통 65535)
    1, //promiscuous mode(무차별 모드): 나에게 오는 패킷뿐만 아니라 타인의 패킷까지 수집함. 0으로 설정하면 무차별 모드를 끔(패킷 수집을 위해선 필수 옵션)
    1000, // 타임아웃 시간 설정(1000ms = 1초 동안 기다려도 패킷이 없으면 넘어가라는 뜻)
    errbuf //에러 메시지는 여기다 저장할 것을 지정
  );
  // handle이 비어있으면 제어권을 얻지 못했다는 뜻이므로 에러 처리
  if(handle == nullptr){
    std::cerr << "장치 열기 실패:" << errbuf << std::endl;
    std::cerr << "-> sudo 권한으로 실행했는지 확인하세요" << std::endl;
    return -1;
  }

  std::cout << "패킷 감지 시작... (인터넷을 사용해보세요)" << std::endl;

  //4. 패킷 낚아채기
  //패킷의 헤더 정보(시간, 길이)를 저장할 구조체 변수 선언
  struct pcap_pkthdr header;

  //실제 패킷 데이터(내용물)을 가리킬 포인터
  //u_char는 unsigned_char로써 0~255, 1바이트를 의미
  const u_char *packet;

  //pcap_next: 앞서 선택한 네트워크 인터페이스를 통해 패킷을 딱 하나만 수집함
  //잡은 패킷의 부가정보를 &header에 저장
  //packet도 포인터 변수가 됨(수집한 패킷의 데이터가 저장되어있는 첫번째 메모리 주소를 저장하고 있음)
  pcap_loop(handle,10,packet_handler,NULL);
  

  pcap_close(handle); //handle 제어를 위해 할당한 메모리 해제
  pcap_freealldevs(interfaces); // 네트워크 인터페이스 목록을 위해 할당한 메모리 해제
  return 0;

  
}

