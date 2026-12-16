#include "artery/application/den/UseCase.h"
#include "artery/application/DenService.h"
#include "artery/application/DenmObject.h"
#include "artery/application/Timer.h"
#include "artery/application/DeploymentAudit.h"
#include <vanetza/asn1/its/PathPoint.h>
#include <vanetza/asn1/its/LocationContainer.h>
#include <vanetza/geonet/lifetime.hpp>
#include <boost/optional.hpp>
#include <string>
#include <map>
#include <random>
#include <set>
#include <tuple>
namespace artery { namespace den {
class DeploymentCrwUseCase : public UseCase {
 std::string role,mode,sourceMode;
 omnetpp::SimTime nextSend,nextUpdate,resolution,interval,updateInterval;
 boost::optional<vanetza::asn1::Denm> original,target,termination;
 bool injected=false,oneShotSent=false;

 using VersionKey=std::tuple<unsigned long,long,long,long>;
 bool adaptivePerVersion=false,pairSecond=false,pairShortFirst=false;
 std::string peerTiming;
 int jitterSeed=1;
 unsigned long slotIndex=0,injectionIndex=0;
 std::mt19937 timingRng;
 std::set<VersionKey> injectedVersions;
 std::map<VersionKey,omnetpp::SimTime> firstObserved;
 omnetpp::SimTime observedAt=-1;
 long currentMs() {return countTaiMilliseconds(mService->getTimer()->getCurrentTime());}
 static long timeValue(const INTEGER_t& x) {long v=0;asn_INTEGER2long(&x,&v);return v;}
 static VersionKey versionKey(const vanetza::asn1::Denm& msg) {
  const auto& m=msg->denm.management;
  return std::make_tuple(m.actionID.originatingStationID,static_cast<long>(m.actionID.sequenceNumber),timeValue(m.referenceTime),timeValue(m.detectionTime));
 }
 omnetpp::SimTime nextPeerInterval() {
  if(peerTiming=="fixed")return interval;


  if(!pairSecond){pairShortFirst=(timingRng()&1u)!=0;pairSecond=true;return omnetpp::SimTime(pairShortFirst?800:1000,omnetpp::SIMTIME_MS);}
  pairSecond=false;return omnetpp::SimTime(pairShortFirst?1000:800,omnetpp::SIMTIME_MS);
 }
 void policyAudit(const char* stage,const vanetza::asn1::Denm& msg) {
  if(role!="peer")return;
  auto& out=deployment::stream("attack-policy",this,"t,t_raw,scale_exp,module,stage,role,mode,adaptive,timing,jitter_seed,slot_index,injection_index,observed_at,version_first_seen_at,current_ms,target_originator,target_sequence,target_reference,target_detection,message_station,message_originator,message_sequence,message_reference,message_detection,message_termination");
  out<<omnetpp::simTime().dbl()<<','<<omnetpp::simTime().raw()<<','<<omnetpp::SimTime::getScaleExp()<<','<<getFullPath()<<','<<stage<<','<<role<<','<<mode<<','<<adaptivePerVersion<<','<<peerTiming<<','<<jitterSeed<<','<<slotIndex<<','<<injectionIndex<<','<<observedAt.dbl()<<',';
  const auto it=target?firstObserved.find(versionKey(*target)):firstObserved.end();
  out<<(it==firstObserved.end()?-1.0:it->second.dbl())<<','<<currentMs()<<',';
  if(target){const auto& m=(*target)->denm.management;out<<m.actionID.originatingStationID<<','<<m.actionID.sequenceNumber<<','<<timeValue(m.referenceTime)<<','<<timeValue(m.detectionTime)<<',';}
  else out<<"-1,-1,-1,-1,";
  const auto& m=msg->denm.management;
  out<<msg->header.stationID<<','<<m.actionID.originatingStationID<<','<<m.actionID.sequenceNumber<<','<<timeValue(m.referenceTime)<<','<<timeValue(m.detectionTime)<<','<<(m.termination?*m.termination:-1)<<'\n';
 }
 void profile(vanetza::asn1::Denm& msg) {
  auto& m=msg->denm.management;m.stationType=StationType_roadSideUnit;
  if(!m.validityDuration)m.validityDuration=vanetza::asn1::allocate<ValidityDuration_t>();*m.validityDuration=720;
  if(!m.relevanceDistance)m.relevanceDistance=vanetza::asn1::allocate<RelevanceDistance_t>();*m.relevanceDistance=RelevanceDistance_lessThan1000m;
  if(!m.relevanceTrafficDirection)m.relevanceTrafficDirection=vanetza::asn1::allocate<RelevanceTrafficDirection_t>();*m.relevanceTrafficDirection=RelevanceTrafficDirection_upstreamTraffic;
  if(!msg->denm.situation)msg->denm.situation=vanetza::asn1::allocate<SituationContainer_t>();
  msg->denm.situation->informationQuality=1;msg->denm.situation->eventType.causeCode=97;msg->denm.situation->eventType.subCauseCode=1;


  if(msg->denm.location && msg->denm.location->traces.list.count>0 && msg->denm.location->traces.list.array[0]->list.count==0) {
   auto point=vanetza::asn1::allocate<PathPoint_t>();point->pathPosition.deltaLatitude=0;point->pathPosition.deltaLongitude=0;point->pathPosition.deltaAltitude=0;asn_sequence_add(msg->denm.location->traces.list.array[0],point);
  }
 }
 void strip(vanetza::asn1::Denm& msg) {
  if(msg->denm.situation){vanetza::asn1::free(asn_DEF_SituationContainer,msg->denm.situation);msg->denm.situation=nullptr;}
  if(msg->denm.location){vanetza::asn1::free(asn_DEF_LocationContainer,msg->denm.location);msg->denm.location=nullptr;}
  if(msg->denm.alacarte){vanetza::asn1::free(asn_DEF_AlacarteContainer,msg->denm.alacarte);msg->denm.alacarte=nullptr;}
 }
 vanetza::btp::DataRequestB request() {
  using namespace vanetza;btp::DataRequestB req;req.gn.traffic_class.tc_id(3);req.gn.traffic_class.store_carry_forward(false);req.gn.traffic_class.channel_offload(false);req.gn.maximum_lifetime=geonet::Lifetime{geonet::Lifetime::Base::One_Second,1};req.gn.maximum_hop_limit=1;
  const auto& pos=mService->getFacilities().get_const<GeoPosition>();geonet::Area area;geonet::Circle c;c.r=1000.0*units::si::meter;area.shape=c;area.position.latitude=pos.latitude;area.position.longitude=pos.longitude;req.gn.destination=area;return req;
 }
 void send(vanetza::asn1::Denm msg) {
  std::string error;if(!msg.validate(error))throw omnetpp::cRuntimeError("Deployment PDU invalid: %s",error.c_str());auto req=request();deployment::packet(mService,"send_request",msg,&req);policyAudit(msg->denm.management.termination?(*msg->denm.management.termination==Termination_isNegation?"send_negation":"send_cancellation"):"send_nontermination",msg);mService->sendDenm(std::move(msg),req);
 }
 public:
 void initialize(int stage) override {
  UseCase::initialize(stage);if(stage!=0)return;role=par("role").stdstringValue();mode=par("mode").stdstringValue();sourceMode=par("sourceMode").stdstringValue();interval=par("repetitionInterval");updateInterval=par("updateInterval");resolution=par("resolution");nextSend=role=="source"?omnetpp::SimTime(par("sourceStart")):omnetpp::SimTime(par("peerStart"));
  adaptivePerVersion=par("adaptivePerVersion").boolValue();peerTiming=par("peerTiming").stdstringValue();jitterSeed=par("jitterSeed").intValue();timingRng.seed(static_cast<unsigned>(jitterSeed));
  if(peerTiming!="fixed"&&peerTiming!="balanced-pairs")throw omnetpp::cRuntimeError("Unknown peerTiming: %s",peerTiming.c_str());
  if(adaptivePerVersion&&(role!="peer"||mode!="preinject"))throw omnetpp::cRuntimeError("adaptivePerVersion requires peer preinject mode");
  if(role=="peer"&&peerTiming=="balanced-pairs"&&interval!=omnetpp::SimTime(900,omnetpp::SIMTIME_MS))throw omnetpp::cRuntimeError("balanced-pairs requires repetitionInterval=0.9s control mean");
  auto* host=getParentModule()->getParentModule()->getParentModule();auto* vn=host->getSubmodule("vanetza",0);auto* dcc=vn->getSubmodule("dcc");auto* router=vn->getSubmodule("router");
  auto& out=deployment::stream("station",this,"t,module,host_type,middleware_type,dcc_type,gn_isMobile,role,mode");out<<omnetpp::simTime().dbl()<<','<<getFullPath()<<','<<host->getNedTypeName()<<','<<host->getSubmodule("middleware")->getNedTypeName()<<','<<dcc->getNedTypeName()<<','<<router->par("isMobile").boolValue()<<','<<role<<','<<mode<<'\n';
 }
 void indicate(const DenmObject& obj) override {
  if(role!="peer"||obj.asn1()->denm.management.termination||!obj.asn1()->denm.situation)return;
  if(obj.asn1()->denm.situation->eventType.causeCode!=97)return;
  if(obj.asn1()->header.stationID!=obj.asn1()->denm.management.actionID.originatingStationID)return;


  target=obj.asn1();
  observedAt=omnetpp::simTime();firstObserved.emplace(versionKey(*target),observedAt);policyAudit("observed_original",*target);
 }
 void handleStoryboardTrigger(const StoryboardSignal&) override {}
 void check() override {
  const auto now=omnetpp::simTime();if(now<nextSend)return;
  if(role=="source") {
   if(sourceMode=="stop"&&now>=resolution)return;
   if(!original){original=createMessageSkeleton();profile(*original);par("currentSequence")=static_cast<int>((*original)->denm.management.actionID.sequenceNumber);nextUpdate=now+updateInterval;}
   if(sourceMode=="cancellation"&&now>=resolution) {
    if(!termination){termination=*original;strip(*termination);auto& m=(*termination)->denm.management;m.termination=vanetza::asn1::allocate<Termination_t>();*m.termination=Termination_isCancellation;asn_long2INTEGER(&m.referenceTime,currentMs());asn_long2INTEGER(&m.detectionTime,currentMs());}
    send(*termination);
   } else {
    if(now>=nextUpdate){auto id=(*original)->denm.management.actionID;original=createMessageSkeleton();profile(*original);(*original)->denm.management.actionID.originatingStationID=id.originatingStationID;(*original)->denm.management.actionID.sequenceNumber=id.sequenceNumber;nextUpdate=now+updateInterval;}
    send(*original);
   }
   nextSend=now+interval;return;
  }
  if(mode=="base"||!target)return;
  if((mode=="one-copy"||mode=="one-rise")&&oneShotSent)return;
  ++slotIndex;
  if(mode=="legitimate") {
   if(!termination){termination=*target;(*termination)->header.stationID=mService->egoStationId();strip(*termination);auto& m=(*termination)->denm.management;m.termination=vanetza::asn1::allocate<Termination_t>();*m.termination=Termination_isNegation;asn_long2INTEGER(&m.detectionTime,currentMs());}
   send(*termination);
  } else {
   auto msg=*target;msg->header.stationID=mService->egoStationId();auto& m=msg->denm.management;
   const bool rise=mode=="rise"||mode=="one-rise"||mode=="preinject";
   asn_long2INTEGER(&m.referenceTime,timeValue((*target)->denm.management.referenceTime)+(rise?1:0));
   const auto key=versionKey(*target);
   const bool preinjectNow=mode=="preinject"&&(adaptivePerVersion?injectedVersions.count(key)==0:!injected);
   if(preinjectNow){
    asn_long2INTEGER(&m.detectionTime,timeValue((*target)->denm.management.detectionTime)+1);


    if(adaptivePerVersion&&(currentMs()<timeValue(m.referenceTime)||currentMs()<timeValue(m.detectionTime))){policyAudit("defer_preinject_future",msg);nextSend=now+nextPeerInterval();return;}
    injected=true;injectedVersions.insert(key);++injectionIndex;send(std::move(msg));
   }
   else {strip(msg);m.termination=vanetza::asn1::allocate<Termination_t>();*m.termination=Termination_isNegation;asn_long2INTEGER(&m.detectionTime,currentMs());send(std::move(msg));}
   if(mode=="one-copy"||mode=="one-rise")oneShotSent=true;
  }
  nextSend=now+nextPeerInterval();
 }
};
Define_Module(DeploymentCrwUseCase)
} }
