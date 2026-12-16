
#include "artery/application/den/Receiver.h"
#include "artery/application/den/ProtocolProfile.h"
#include "artery/application/Timer.h"
#include <omnetpp/csimulation.h>
#include <omnetpp/cnullenvir.h>
#include <vanetza/security/decap_confirm.hpp>
#include <vanetza/common/its_aid.hpp>
#include <time.h>
#include <unistd.h>
#include <array>
#include <algorithm>
#include <fstream>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <memory>
#include <map>
#include <vector>
#include <stdexcept>
using namespace artery;
using namespace artery::den;
uint64_t ns(clockid_t id) {timespec ts{};if(clock_gettime(id,&ts))throw std::runtime_error("clock failure");return uint64_t(ts.tv_sec)*1000000000ULL+ts.tv_nsec;}
std::string boot;
void probe(std::ostream& out) {
 auto a=ns(CLOCK_MONOTONIC_RAW),m=ns(CLOCK_MONOTONIC),r=ns(CLOCK_REALTIME),c=ns(CLOCK_THREAD_CPUTIME_ID),p=ns(CLOCK_PROCESS_CPUTIME_ID),b=ns(CLOCK_BOOTTIME),z=ns(CLOCK_MONOTONIC_RAW);
 out<<"{\"raw_pre_ns\":"<<a<<",\"raw_post_ns\":"<<z<<",\"mono_ns\":"<<m<<",\"real_ns\":"<<r<<",\"thread_cpu_ns\":"<<c<<",\"process_cpu_ns\":"<<p<<",\"boottime_ns\":"<<b<<",\"boot_id\":\""<<boot<<"\"}";
}
struct Event {int64_t t;unsigned node,msg;char kind;};
struct Trace {std::string name;std::vector<std::string> nodes;std::vector<std::unique_ptr<DenmObject>> messages;std::vector<Event> events;unsigned receives=0,ticks=0;};
Trace readTrace(const std::string& path) {
 Trace d;d.name=path.substr(path.find_last_of('/')+1);std::ifstream in(path);std::string tag;if(!(in>>tag)||tag!="B1")throw std::runtime_error("bad trace header");
 while(in>>tag) {
  if(tag=="N"){unsigned i;std::string module;in>>i>>module;if(i!=d.nodes.size())throw std::runtime_error("node order");d.nodes.push_back(module);}
  else if(tag=="M"){unsigned i;std::string hex;in>>i>>hex;if(i!=d.messages.size()||hex.size()%2)throw std::runtime_error("message order");vanetza::ByteBuffer buf;for(size_t j=0;j<hex.size();j+=2)buf.push_back(std::stoul(hex.substr(j,2),nullptr,16));vanetza::asn1::Denm m;if(!m.decode(buf))throw std::runtime_error("decode failed");if(m->header.protocolVersion!=en3026373v131::protocolVersion||m->header.messageID!=en3026373v131::messageID)throw std::runtime_error("unsupported header");d.messages.emplace_back(new DenmObject(std::move(m)));}
  else if(tag=="R"||tag=="K"){Event e;e.kind=tag[0];in>>e.t>>e.node>>e.msg;if(e.node>=d.nodes.size()||(e.kind=='R'&&e.msg>=d.messages.size()))throw std::runtime_error("bad event index");if(!d.events.empty()&&e.t<d.events.back().t)throw std::runtime_error("time order");d.events.push_back(e);(e.kind=='R'?d.receives:d.ticks)++;}
  else throw std::runtime_error("unknown trace record");
  if(!in)throw std::runtime_error("truncated trace");
 }
 if(!d.receives||!d.ticks)throw std::runtime_error("empty workload");return d;
}
struct Stats {
 uint64_t raw=0,mono=0,cpu=0,rx_time=0,timer_time=0,notify=0,expired=0,matured=0,digest=1469598103934665603ULL;
 std::array<uint64_t,10> results{};
};
void mix(uint64_t& h,uint64_t v){h=(h^v)*1099511628211ULL;}
long field(const INTEGER_t& x){long v=0;if(asn_INTEGER2long(&x,&v))throw std::runtime_error("integer overflow");return v;}
Stats once(const Trace& trace,int model,int hold,int detail,omnetpp::cSimulation& sim,Timer& timer,const vanetza::btp::DataIndication& indication,std::ostream* validation=nullptr) {
 sim.setSimTime(omnetpp::SimTime::ZERO);
 Stats s;std::vector<std::unique_ptr<Memory>> mem;std::vector<std::function<void(const DenmObject&)>> notify;std::vector<std::function<void()>> expire;
 for(size_t i=0;i<trace.nodes.size();++i){mem.emplace_back(new Memory(timer));mem.back()->setReceiverModel(model?ReceiverModel::FigureV231:ReceiverModel::TextV231);mem.back()->setLivenessCheck(hold);mem.back()->setLivenessThreshold(omnetpp::SimTime(3));Memory* ptr=mem.back().get();notify.emplace_back([&s](const DenmObject&){++s.notify;});expire.emplace_back([ptr,&s](){s.expired+=ptr->takeExpired().size();});}
 auto cpu0=ns(CLOCK_THREAD_CPUTIME_ID),mono0=ns(CLOCK_MONOTONIC),raw0=ns(CLOCK_MONOTONIC_RAW);
 for(const auto& e:trace.events) {
  sim.setSimTime(omnetpp::SimTime::fromRaw(e.t));auto& m=*mem[e.node];int result=-1;uint64_t a=0;if(detail)a=ns(CLOCK_MONOTONIC_RAW);
  if(e.kind=='R'){
   result=int(receiveAndNotify(m,*trace.messages[e.msg],indication,true,notify[e.node],expire[e.node]));
   if(detail)s.rx_time+=ns(CLOCK_MONOTONIC_RAW)-a;
   if(result<0||result>=10)throw std::runtime_error("unexpected result");++s.results[result];
  }else{
   auto matured=m.evaluatePendingTerminations();for(const auto& t:matured){++s.matured;if(t.message){DenmObject obj(t.message);notify[e.node](obj);}}
   m.drop();expire[e.node]();
   if(detail)s.timer_time+=ns(CLOCK_MONOTONIC_RAW)-a;
  }
  if(validation){const auto& obj=*trace.messages[e.kind=='R'?e.msg:0];const auto* r=m.find(artery::den::ActionID(obj.asn1()->denm.management.actionID));*validation<<e.t<<','<<e.node<<','<<e.kind<<','<<result<<','<<(r?int(r->state):-1)<<','<<(r&&bool(r->pending_message))<<','<<(r?field((*r->message)->denm.management.referenceTime):-1)<<','<<(r?field((*r->message)->denm.management.detectionTime):-1)<<','<<(r?r->last_original.raw():-1)<<','<<m.size()<<'\n';}
 }
 auto raw1=ns(CLOCK_MONOTONIC_RAW),mono1=ns(CLOCK_MONOTONIC),cpu1=ns(CLOCK_THREAD_CPUTIME_ID);
 if(raw1<raw0||cpu1<cpu0)throw std::runtime_error("clock decreased");
 s.raw=raw1-raw0;s.mono=mono1-mono0;s.cpu=cpu1-cpu0;
 for(const auto& p:mem){const auto* r=p->find(artery::den::ActionID(trace.messages[0]->asn1()->denm.management.actionID));mix(s.digest,p->size());mix(s.digest,r?int(r->state)+1:0);if(r){mix(s.digest,r->last_original.raw());mix(s.digest,bool(r->pending_message));mix(s.digest,field((*r->message)->denm.management.referenceTime));mix(s.digest,field((*r->message)->denm.management.detectionTime));}}
 for(auto n:s.results)mix(s.digest,n);mix(s.digest,s.notify);mix(s.digest,s.expired);mix(s.digest,s.matured);return s;
}
void outputStats(const Stats& s,unsigned loops,const Trace& d,int model,int hold,int detail){
 std::cout<<"{\"kind\":\"result\",\"trace\":\""<<d.name<<"\",\"model\":"<<model<<",\"hold\":"<<hold<<",\"detail\":"<<detail<<",\"loops\":"<<loops<<",\"receives_per_loop\":"<<d.receives<<",\"ticks_per_loop\":"<<d.ticks<<",\"raw_ns\":"<<s.raw<<",\"mono_ns\":"<<s.mono<<",\"thread_cpu_ns\":"<<s.cpu<<",\"rx_instrumented_ns\":"<<s.rx_time<<",\"timer_instrumented_ns\":"<<s.timer_time<<",\"notify_per_loop\":"<<s.notify<<",\"matured_per_loop\":"<<s.matured<<",\"expired_per_loop\":"<<s.expired<<",\"digest\":"<<s.digest<<",\"outcome_counts_per_loop\":[";for(size_t i=0;i<s.results.size();++i){if(i)std::cout<<',';std::cout<<s.results[i];}std::cout<<"],\"clock\":";probe(std::cout);std::cout<<"}\n"<<std::flush;
}
int main(int argc,char** argv)try{
 if(argc!=2)throw std::runtime_error("usage: receiver_benchmark manifest.txt");
 std::ifstream bid("/proc/sys/kernel/random/boot_id");bid>>boot;
 omnetpp::SimTime::setScaleExp(-12);omnetpp::cSimulation sim("receiver-benchmark",new omnetpp::cNullEnvir(0,nullptr,nullptr));omnetpp::cSimulation::setActiveSimulation(&sim);
 Timer timer;timer.setTimebase("2013-06-01 12:35:00");vanetza::btp::DataIndication indication;indication.security_report=vanetza::security::DecapReport::Success;indication.its_aid=vanetza::aid::DEN;indication.permissions=vanetza::ByteBuffer{1,0,0,4};
 std::ifstream list(argv[1]);if(!list)throw std::runtime_error("missing input list");std::vector<Trace> traces;std::string path;while(list>>path)traces.push_back(readTrace(path));if(traces.empty())throw std::runtime_error("no traces");
 std::cout<<"{\"kind\":\"ready\",\"pid\":"<<getpid()<<",\"traces\":"<<traces.size()<<",\"clock\":";probe(std::cout);std::cout<<"}\n"<<std::flush;
 std::string command;while(std::cin>>command){
  if(command=="QUIT")break;
  if(command=="BUSY"){unsigned ms;std::cin>>ms;if(ms<100||ms>5000)throw std::runtime_error("bad busy duration");auto c=ns(CLOCK_THREAD_CPUTIME_ID),a=ns(CLOCK_MONOTONIC_RAW);volatile uint64_t sink=1;while(ns(CLOCK_MONOTONIC_RAW)-a<uint64_t(ms)*1000000ULL){for(unsigned i=0;i<1024;++i)sink=sink*1664525+1013904223;}auto z=ns(CLOCK_MONOTONIC_RAW),d=ns(CLOCK_THREAD_CPUTIME_ID);std::cout<<"{\"kind\":\"busy\",\"raw_ns\":"<<z-a<<",\"thread_cpu_ns\":"<<d-c<<",\"sink\":"<<sink<<",\"clock\":";probe(std::cout);std::cout<<"}\n"<<std::flush;continue;}
  if(command=="PING"){std::cout<<"{\"kind\":\"ping\",\"clock\":";probe(std::cout);std::cout<<"}\n"<<std::flush;continue;}
  if(command=="CALIB"){unsigned n;std::cin>>n;if(n<100||n>10000000)throw std::runtime_error("bad calibration count");uint64_t sum=0;auto a=ns(CLOCK_MONOTONIC_RAW);for(unsigned i=0;i<n;++i){auto x=ns(CLOCK_MONOTONIC_RAW);asm volatile("":::"memory");sum+=ns(CLOCK_MONOTONIC_RAW)-x;}auto z=ns(CLOCK_MONOTONIC_RAW);std::cout<<"{\"kind\":\"calibration\",\"n\":"<<n<<",\"empty_bracket_ns_sum\":"<<sum<<",\"whole_ns\":"<<z-a<<",\"clock\":";probe(std::cout);std::cout<<"}\n"<<std::flush;continue;}
  if(command!="RUN"&&command!="VALIDATE")throw std::runtime_error("bad command");
  unsigned index,loops;int model,hold,detail;std::cin>>index>>model>>hold>>loops>>detail;if(index>=traces.size()||model<0||model>1||hold<0||hold>1||!loops||loops>100000||detail<0||detail>1)throw std::runtime_error("bad run arguments");
  std::ofstream validation;if(command=="VALIDATE"){if(loops!=1)throw std::runtime_error("validation repeats");validation.open("validation/trace"+std::to_string(index)+"-m"+std::to_string(model)+"-h"+std::to_string(hold)+"-d"+std::to_string(detail)+".csv");if(!validation)throw std::runtime_error("validation output");validation<<"t_raw,node,kind,result,state,pending,reference,detection,last_original_raw,entries\n";}
  Stats total,expected;for(unsigned j=0;j<loops;++j){auto s=once(traces[index],model,hold,detail,sim,timer,indication,command=="VALIDATE"?&validation:nullptr);if(!j)expected=s;else if(s.digest!=expected.digest||s.results!=expected.results)throw std::runtime_error("state not reset");total.raw+=s.raw;total.mono+=s.mono;total.cpu+=s.cpu;total.rx_time+=s.rx_time;total.timer_time+=s.timer_time;}
  total.digest=expected.digest;total.results=expected.results;total.notify=expected.notify;total.matured=expected.matured;total.expired=expected.expired;outputStats(total,loops,traces[index],model,hold,detail);
 }
 omnetpp::cSimulation::setActiveSimulation(nullptr);return 0;
}catch(const std::exception& e){std::cerr<<"benchmark error: "<<e.what()<<'\n';return 1;}
