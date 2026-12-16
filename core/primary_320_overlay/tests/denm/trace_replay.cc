
#include "artery/application/den/Receiver.h"
#include "artery/application/den/ProtocolProfile.h"
#include "artery/application/Timer.h"
#include <omnetpp/csimulation.h>
#include <omnetpp/cnullenvir.h>
#include <vanetza/security/decap_confirm.hpp>
#include <vanetza/common/its_aid.hpp>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <array>
#include <stdexcept>
using namespace artery;
using namespace artery::den;
int main(int argc,char**argv) {
 if(argc!=3)return 2;
 omnetpp::SimTime::setScaleExp(-12);
 omnetpp::cSimulation sim("receiver-trace",new omnetpp::cNullEnvir(0,nullptr,nullptr));
 omnetpp::cSimulation::setActiveSimulation(&sim);
 Timer timer;timer.setTimebase("2013-06-01 12:35:00");
 vanetza::btp::DataIndication indication;
 indication.security_report=vanetza::security::DecapReport::Success;
 indication.its_aid=vanetza::aid::DEN;indication.permissions=vanetza::ByteBuffer{1,0,0,4};
 std::ifstream in(argv[1]);std::ofstream out(argv[2]);if(!in||!out)return 2;
 out<<std::setprecision(17)<<"node,t,T,kind,result,before,state,pending,last_original,expiry,termination\n";
 const std::array<int,5> thresholds{{0,1,2,3,5}};
 std::array<std::unique_ptr<Memory>,5> memories;
 std::string kind,node;long origin=0,seq=0;
 auto state=[&](Memory& mem,const artery::den::ActionID& id){auto*r=mem.find(id);return r&&r->expiry()>=timer.getCurrentTime()?static_cast<int>(r->state):-1;};
 while(in>>kind) {
  if(kind=="N") {
   in>>node>>origin>>seq;
   if(!in)throw std::runtime_error("bad replay node input");
   for(unsigned i=0;i<5;++i){memories[i].reset(new Memory(timer));memories[i]->setReceiverModel(ReceiverModel::TextV231);memories[i]->setLivenessCheck(thresholds[i]>0);memories[i]->setLivenessThreshold(omnetpp::SimTime(thresholds[i]));}
   continue;
  }
  if(kind!="R"&&kind!="K"&&kind!="S")throw std::runtime_error("unknown replay record");
  double t;in>>t;if(!in)throw std::runtime_error("bad replay time input");sim.setSimTime(omnetpp::SimTime(t));
  long ref=0,det=0,term=-1,sender=0,valid=600,cause=-1;int keep=1;
  long protocolVersion=en3026373v131::protocolVersion,messageID=en3026373v131::messageID;

  if(kind=="R")in>>ref>>det>>term>>sender>>valid>>cause>>keep>>protocolVersion>>messageID;
  if(!in)throw std::runtime_error("bad replay input");
  if(kind=="R"&&(protocolVersion!=en3026373v131::protocolVersion||messageID!=en3026373v131::messageID))throw std::runtime_error("unsupported replay DENM header");
  if(!memories[0])throw std::runtime_error("replay event before node input");
  vanetza::asn1::Denm m;m->header.protocolVersion=protocolVersion;m->header.messageID=messageID;m->header.stationID=sender;
  auto& mg=m->denm.management;mg.actionID.originatingStationID=origin;mg.actionID.sequenceNumber=seq;
  asn_long2INTEGER(&mg.referenceTime,ref);asn_long2INTEGER(&mg.detectionTime,det);
  if(valid>=0){mg.validityDuration=vanetza::asn1::allocate<ValidityDuration_t>();*mg.validityDuration=valid;}
  if(term>=0){mg.termination=vanetza::asn1::allocate<Termination_t>();*mg.termination=term;}
  if(cause>=0){m->denm.situation=vanetza::asn1::allocate<SituationContainer_t>();m->denm.situation->eventType.causeCode=cause;}
  DenmObject obj(m);artery::den::ActionID id(mg.actionID);
  for(unsigned i=0;i<5;++i){auto&mem=*memories[i];int before=state(mem,id),result=-1;std::string event=kind;long termination=term;
   if(kind=="R"&&keep){result=static_cast<int>(receiveAndNotify(mem,obj,indication,true,[](const DenmObject&){},[&](){mem.takeExpired();}));}
   else if(kind=="R"){event="L";}
   else if(kind=="K"){
    auto matured=mem.evaluatePendingTerminations();mem.drop();auto expired=mem.takeExpired();
    if(!matured.empty()){event="M";termination=*(*matured[0].message)->denm.management.termination;}
    else if(!expired.empty()){event="E";}
   }
   const auto*r=mem.find(id);int after=state(mem,id);
   if(event!="K")out<<node<<','<<t<<','<<thresholds[i]<<','<<event<<','<<result<<','<<before<<','<<after<<','<<(r&&r->pending_message)<<','<<(r?r->last_original.dbl():-1)<<','<<(r?static_cast<double>(countTaiMilliseconds(r->expiry()))/1000.0:-1)<<','<<termination<<'\n';
  }
 }
 omnetpp::cSimulation::setActiveSimulation(nullptr);
}
