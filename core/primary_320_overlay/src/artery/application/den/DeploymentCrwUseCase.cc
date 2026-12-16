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
namespace artery { namespace den {
class DeploymentCrwUseCase : public UseCase {
 std::string role,mode,sourceMode;
 omnetpp::SimTime nextSend,nextUpdate,resolution,interval,updateInterval;
 boost::optional<vanetza::asn1::Denm> original,target,termination;
 bool injected=false,oneShotSent=false;
 long currentMs() {return countTaiMilliseconds(mService->getTimer()->getCurrentTime());}
 static long timeValue(const INTEGER_t& x) {long v=0;asn_INTEGER2long(&x,&v);return v;}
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
  std::string error;if(!msg.validate(error))throw omnetpp::cRuntimeError("Deployment PDU invalid: %s",error.c_str());auto req=request();deployment::packet(mService,"send_request",msg,&req);mService->sendDenm(std::move(msg),req);
 }
 public:
 void initialize(int stage) override {
  UseCase::initialize(stage);if(stage!=0)return;role=par("role").stdstringValue();mode=par("mode").stdstringValue();sourceMode=par("sourceMode").stdstringValue();interval=par("repetitionInterval");updateInterval=par("updateInterval");resolution=par("resolution");nextSend=role=="source"?omnetpp::SimTime(par("sourceStart")):omnetpp::SimTime(par("peerStart"));
  auto* host=getParentModule()->getParentModule()->getParentModule();auto* vn=host->getSubmodule("vanetza",0);auto* dcc=vn->getSubmodule("dcc");auto* router=vn->getSubmodule("router");
  auto& out=deployment::stream("station",this,"t,module,host_type,middleware_type,dcc_type,gn_isMobile,role,mode");out<<omnetpp::simTime().dbl()<<','<<getFullPath()<<','<<host->getNedTypeName()<<','<<host->getSubmodule("middleware")->getNedTypeName()<<','<<dcc->getNedTypeName()<<','<<router->par("isMobile").boolValue()<<','<<role<<','<<mode<<'\n';
 }
 void indicate(const DenmObject& obj) override {
  if(role!="peer"||obj.asn1()->denm.management.termination||!obj.asn1()->denm.situation)return;
  if(obj.asn1()->denm.situation->eventType.causeCode!=97)return;
  if(obj.asn1()->header.stationID!=obj.asn1()->denm.management.actionID.originatingStationID)return;


  target=obj.asn1();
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
  if(mode=="legitimate") {
   if(!termination){termination=*target;(*termination)->header.stationID=mService->egoStationId();strip(*termination);auto& m=(*termination)->denm.management;m.termination=vanetza::asn1::allocate<Termination_t>();*m.termination=Termination_isNegation;asn_long2INTEGER(&m.detectionTime,currentMs());}
   send(*termination);
  } else {
   auto msg=*target;msg->header.stationID=mService->egoStationId();auto& m=msg->denm.management;
   const bool rise=mode=="rise"||mode=="one-rise"||mode=="preinject";
   asn_long2INTEGER(&m.referenceTime,timeValue((*target)->denm.management.referenceTime)+(rise?1:0));
   if(mode=="preinject"&&!injected){asn_long2INTEGER(&m.detectionTime,timeValue((*target)->denm.management.detectionTime)+1);injected=true;send(std::move(msg));}
   else {strip(msg);m.termination=vanetza::asn1::allocate<Termination_t>();*m.termination=Termination_isNegation;asn_long2INTEGER(&m.detectionTime,currentMs());send(std::move(msg));}
   if(mode=="one-copy"||mode=="one-rise")oneShotSent=true;
  }
  nextSend=now+interval;
 }
};
Define_Module(DeploymentCrwUseCase)
} }
