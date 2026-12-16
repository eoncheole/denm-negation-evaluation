#ifndef DEPLOYMENT_CRW_AUDIT_H
#define DEPLOYMENT_CRW_AUDIT_H
#include "artery/application/DenService.h"
#include <vanetza/asn1/denm.hpp>
#include <vanetza/geonet/areas.hpp>
#include <vanetza/geonet/traffic_class.hpp>
#include <vanetza/access/data_request.hpp>
#include <vanetza/net/chunk_packet.hpp>
#include <omnetpp.h>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <map>
#include <memory>
#include <sstream>
namespace artery { namespace deployment {
inline std::string hex(const vanetza::ByteBuffer& b) { std::ostringstream s; for(auto x:b) s<<std::hex<<std::setw(2)<<std::setfill('0')<<unsigned(x); return s.str(); }
inline std::ofstream& stream(const std::string& kind, omnetpp::cModule* module, const std::string& header) {
 static std::map<std::string,std::unique_ptr<std::ofstream>> streams;
 const auto key=kind+"-"+std::to_string(module->getId());
 auto& ptr=streams[key];
 if(!ptr) { const char* dir=std::getenv("DENM_DEPLOYMENT_AUDIT_DIR"); if(!dir) throw omnetpp::cRuntimeError("Missing deployment audit directory"); ptr.reset(new std::ofstream(std::string(dir)+"/"+key+".csv")); if(!*ptr) throw omnetpp::cRuntimeError("Deployment audit open failed"); *ptr<<std::setprecision(17)<<header<<'\n'; }
 return *ptr;
}
inline void packet(omnetpp::cModule* mod,const char* stage,const vanetza::asn1::Denm& denm,const vanetza::btp::DataRequestB* request=nullptr) {
 const auto& m=denm->denm.management; long r=0,d=0; asn_INTEGER2long(&m.referenceTime,&r);asn_INTEGER2long(&m.detectionTime,&d);
 auto& s=stream("profile",mod,"t,t_raw,t_us,scale_exp,module,stage,protocolVersion,messageID,stationId,originator,sequence,reference,detection,termination,validityDuration,stationType,situation_present,location_present,alacarte_present,causeCode,subCauseCode,relevanceDistance,relevanceTrafficDirection,trace_count,trace_point_count,eventLatitude,eventLongitude,tc,dccProfile,maxHopLimit,gnLifetime_s,destinationRadius_m,storeCarryForward,channelOffload,uper_hex");
 int pts=0; if(denm->denm.location) for(int i=0;i<denm->denm.location->traces.list.count;++i) pts+=denm->denm.location->traces.list.array[i]->list.count;
 int tc=-1,dp=-1,hops=-1,scf=-1,offload=-1;double lifetime=-1,radius=-1;
 if(request) {tc=request->gn.traffic_class.raw()&63;dp=static_cast<int>(vanetza::geonet::map_tc_onto_profile(request->gn.traffic_class));hops=request->gn.maximum_hop_limit?*request->gn.maximum_hop_limit:-1;scf=request->gn.traffic_class.store_carry_forward();offload=request->gn.traffic_class.channel_offload();if(request->gn.maximum_lifetime)lifetime=request->gn.maximum_lifetime->decode().value(); if(auto area=boost::get<vanetza::geonet::Area>(&request->gn.destination))if(auto circle=boost::get<vanetza::geonet::Circle>(&area->shape))radius=circle->r.value();}
 s<<omnetpp::simTime().dbl()<<','<<omnetpp::simTime().raw()<<','<<omnetpp::simTime().inUnit(omnetpp::SIMTIME_US)<<','<<omnetpp::SimTime::getScaleExp()<<','<<mod->getFullPath()<<','<<stage<<','<<denm->header.protocolVersion<<','<<denm->header.messageID<<','<<denm->header.stationID<<','<<m.actionID.originatingStationID<<','<<m.actionID.sequenceNumber<<','<<r<<','<<d<<','<<(m.termination?*m.termination:-1)<<','<<(m.validityDuration?*m.validityDuration:-1)<<','<<m.stationType<<','<<bool(denm->denm.situation)<<','<<bool(denm->denm.location)<<','<<bool(denm->denm.alacarte)<<','<<(denm->denm.situation?denm->denm.situation->eventType.causeCode:-1)<<','<<(denm->denm.situation?denm->denm.situation->eventType.subCauseCode:-1)<<','<<(m.relevanceDistance?*m.relevanceDistance:-1)<<','<<(m.relevanceTrafficDirection?*m.relevanceTrafficDirection:-1)<<','<<(denm->denm.location?denm->denm.location->traces.list.count:0)<<','<<pts<<','<<m.eventPosition.latitude<<','<<m.eventPosition.longitude<<','<<tc<<','<<dp<<','<<hops<<','<<lifetime<<','<<radius<<','<<scf<<','<<offload<<','<<hex(denm.encode())<<'\n';
}
inline void air(omnetpp::cSimpleModule* mod,const vanetza::access::DataRequest& req,const vanetza::ChunkPacket& payload) {
 if(mod->getFullPath().find("rsu_")==std::string::npos)return;
 vanetza::ByteBuffer network;payload.layer(vanetza::OsiLayer::Network).convert(network);
 auto& s=stream("airtx",mod,"t,t_raw,t_us,scale_exp,module,module_type,source,destination,priority,network_hex");
 s<<omnetpp::simTime().dbl()<<','<<omnetpp::simTime().raw()<<','<<omnetpp::simTime().inUnit(omnetpp::SIMTIME_US)<<','<<omnetpp::SimTime::getScaleExp()<<','<<mod->getFullPath()<<','<<mod->getNedTypeName()<<','<<req.source_addr<<','<<req.destination_addr<<','<<static_cast<int>(req.access_category)<<','<<hex(network)<<'\n';
}
} }
#endif
