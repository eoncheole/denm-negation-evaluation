#include "artery/application/DenService.h"
#include "artery/application/Timer.h"
#include "traci/Core.h"
#include "traci/API.h"
#include <omnetpp.h>
#include <fstream>
#include <iomanip>
#include <cstring>
namespace artery {
class DeploymentObserver : public omnetpp::cSimpleModule {
 omnetpp::cMessage* tick=nullptr;std::ofstream out,probe;
 public:
 ~DeploymentObserver(){cancelAndDelete(tick);}
 void initialize() override {
  out.open(par("routeLogFile").stdstringValue());probe.open(par("probeLogFile").stdstringValue());if(!out||!probe)throw omnetpp::cRuntimeError("Cannot open deployment observer");
  out<<std::setprecision(17)<<"t,t_raw,traciId,module,stationId,role,edge,lane,routeIndex,lanePos,odometer,speed,x,y,cam,denm,route\n";
  probe<<std::setprecision(17)<<"t,t_raw,module,sourceStationId,active,pending,state,reference,detection,expiry_ms\n";
  tick=new omnetpp::cMessage("deployment-sample");scheduleAt(omnetpp::simTime()+omnetpp::SimTime(0.1),tick);
 }
 void handleMessage(omnetpp::cMessage*) override {
  auto* sys=getSystemModule();if(!sys->getSubmodule("rsu_source")||!sys->getSubmodule("rsu_probe")){scheduleAt(omnetpp::simTime()+omnetpp::SimTime(0.1),tick);return;}auto* source=omnetpp::check_and_cast<DenService*>(sys->getSubmodule("rsu_source")->getSubmodule("middleware")->getSubmodule("DenService"));auto sourceId=source->egoStationId();
  auto api=omnetpp::check_and_cast<::traci::Core*>(sys->getSubmodule("traci")->getSubmodule("core"))->getAPI();
  for(omnetpp::cModule::SubmoduleIterator it(sys);!it.end();++it){auto* host=*it;if(std::strcmp(host->getName(),"node"))continue;auto* service=dynamic_cast<DenService*>(host->getSubmodule("middleware")->getSubmodule("DenService"));if(!service)continue;const auto id=service->egoTraciId();const auto xy=api->vehicle.getPosition(id);
   out<<omnetpp::simTime().dbl()<<','<<omnetpp::simTime().raw()<<','<<id<<','<<service->getFullPath()<<','<<service->egoStationId()<<",honest,"<<api->vehicle.getRoadID(id)<<','<<api->vehicle.getLaneID(id)<<','<<api->vehicle.getRouteIndex(id)<<','<<api->vehicle.getLanePosition(id)<<','<<api->vehicle.getDistance(id)<<','<<api->vehicle.getSpeed(id)<<','<<xy.x<<','<<xy.y<<','<<service->awareViaCam(sourceId)<<','<<service->awareViaDenm(sourceId)<<',';for(const auto& edge:api->vehicle.getRoute(id))out<<edge<<' ';out<<'\n';
  }
  auto* p=omnetpp::check_and_cast<DenService*>(sys->getSubmodule("rsu_probe")->getSubmodule("middleware")->getSubmodule("DenService"));ActionID_t action{};action.originatingStationID=sourceId;action.sequenceNumber=source->getSubmodule("deployment")->par("currentSequence").intValue();const auto* entry=p->getMemory()->find(den::ActionID(action));long r=-1,d=-1,expiry=-1;int state=-1,pending=0;
  if(entry){auto& m=(*entry->message)->denm.management;asn_INTEGER2long(&m.referenceTime,&r);asn_INTEGER2long(&m.detectionTime,&d);state=static_cast<int>(entry->state);pending=bool(entry->pending_message);expiry=countTaiMilliseconds(entry->expiry());}
  probe<<omnetpp::simTime().dbl()<<','<<omnetpp::simTime().raw()<<','<<p->getFullPath()<<','<<sourceId<<','<<p->awareViaDenm(sourceId)<<','<<pending<<','<<state<<','<<r<<','<<d<<','<<expiry<<'\n';
  scheduleAt(omnetpp::simTime()+omnetpp::SimTime(0.1),tick);
 }
};
Define_Module(DeploymentObserver)
}
