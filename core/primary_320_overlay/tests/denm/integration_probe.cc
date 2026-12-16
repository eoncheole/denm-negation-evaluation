#include "artery/application/DenService.h"
#include "artery/application/Timer.h"
#include <omnetpp.h>
#include <map>



class DenmReceptionProbe : public omnetpp::cSimpleModule, public omnetpp::cListener
{
    long raw = 0, accepted = 0, deferred = 0, cancellations = 0, sentCancellations = 0;
    long crw = 0, negations = 0, rejected = 0;
    std::map<std::pair<int,uint32_t>, bool> wasActive;
    std::map<uint32_t, std::pair<long,long>> firstCancellation;
    static long value(const INTEGER_t& n) {
        long v; if (asn_INTEGER2long(&n,&v)) { throw omnetpp::cRuntimeError("invalid time"); } return v;
    }
    void require(bool ok, const char* msg) { if (!ok) { throw omnetpp::cRuntimeError("DENM probe: %s",msg); } }
protected:
    void initialize() override {
        for (const char* signal : {"DenmReceived", "DenmAccepted", "DenmDeferred", "DenmSent", "DenmSecurityRejected"}) {
            getSimulation()->getSystemModule()->subscribe(signal,this);
        }
    }
    void receiveSignal(omnetpp::cComponent* source, omnetpp::simsignal_t id, omnetpp::cObject* object, omnetpp::cObject*) override {
        auto* denm = dynamic_cast<artery::DenmObject*>(object);
        auto* service = dynamic_cast<artery::DenService*>(source);
        if (!denm || !service) { return; }
        const auto& mgmt = denm->asn1()->denm.management;
        const auto signal = std::string(omnetpp::cComponent::getSignalName(id));

        require(denm->asn1()->header.protocolVersion == 2, "DENM protocolVersion is not EN 302 637-3 V1.3.1 value 2");
        require(denm->asn1()->header.messageID == 1, "DENM messageID is not 1");
        require(service->par("receiverModel").stdstringValue() == "text-v231", "wrong receiver model");
        require(service->par("requireDenmSecurity").boolValue(), "security disabled");
        auto* vanetza = service->getParentModule()->getParentModule()->getSubmodule("vanetza",0);
        auto* security = vanetza->getSubmodule("security");
        require(security->par("VerifyService").stdstringValue() == "straight" &&
            security->par("CryptoBackend").stdstringValue() == "CryptoPP" &&
            security->par("requireRealVerification").boolValue() &&
            vanetza->getSubmodule("router")->par("requireVerifiedPackets").boolValue(), "wrong security path");
        if (service->par("warningCauseCode").intValue() == 97) {
            require(security->par("CertificateProvider").stdstringValue() ==
                (par("expectUnauthorized").boolValue() ? "DenmTest" : "DenmTestCRW"), "wrong CRW credential");
        }
        if (par("expectDeferred").boolValue()) { require(service->par("livenessCheck").boolValue(), "liveness disabled"); }
        if (signal == "DenmSecurityRejected") { ++rejected; return; }
        if (signal == "DenmReceived") { ++raw; return; }
        if (signal == "DenmSent") {
            if (mgmt.termination && *mgmt.termination == 0) {
                ++sentCancellations;
                const auto times = std::make_pair(value(mgmt.detectionTime), value(mgmt.referenceTime));
                auto first = firstCancellation.emplace(mgmt.actionID.originatingStationID,times);
                require(first.second || first.first->second == times,"cancellation repetition changed times");
                const auto expected = artery::countTaiMilliseconds(service->getTimer()->getTimeFor(omnetpp::SimTime(8)));
                require(times.first >= static_cast<long>(expected) && times.first <= static_cast<long>(expected+100),
                    "cancellation detection time is not the actual termination detection tick");
            }
            return;
        }
        auto memory = service->getMemory();
        const auto* entry = memory->find(artery::den::ActionID(mgmt.actionID));
        require(entry != nullptr,"accepted/deferred event missing from memory");
        if (signal == "DenmDeferred") {
            ++deferred;
            require(entry->state == artery::den::DenmState::Active && entry->pending_message,
                "deferred negation overwrote active warning");
            require(mgmt.termination && *mgmt.termination == 1,"cancellation was deferred");
            require(service->awareViaDenm(mgmt.actionID.originatingStationID),"held warning not visible to application");
        } else {
            ++accepted;
            const auto& stored = (*entry->message)->denm.management;
            require(value(stored.referenceTime) == value(mgmt.referenceTime) && value(stored.detectionTime) == value(mgmt.detectionTime),
                "accepted message timestamps not stored");
            const auto key = std::make_pair(service->getId(), static_cast<uint32_t>(mgmt.actionID.originatingStationID));
            if (!mgmt.termination) {
                require(service->awareViaDenm(mgmt.actionID.originatingStationID), "accepted event did not create warning");
                wasActive[key] = true;
                if (denm->asn1()->denm.situation->eventType.causeCode == 97) { ++crw; }
            }
            if (mgmt.termination) {
                if (*mgmt.termination == 1 && wasActive[key]) { ++negations; }
                wasActive[key] = false;
                require(!service->awareViaDenm(mgmt.actionID.originatingStationID),"terminated warning still active");
                require(!entry->pending_message,"accepted termination retained pending");
                if (*mgmt.termination == 0) {
                    ++cancellations;
                    require(entry->state == artery::den::DenmState::Cancelled,"wrong cancellation state");
                }
            }
        }
    }
    void finish() override {
        if (par("expectUnauthorized").boolValue()) {
            require(raw > 0 && rejected > 0 && accepted == 0, "unauthorized CRW accepted or not exercised");
            recordScalar("assertionsPassed",1); recordScalar("rejected",rejected); return;
        }
        if (par("expectCrw").boolValue() || par("expectNegation").boolValue()) {
            require(crw > 0, "CRW warning not exercised");
        }
        if (par("expectNegation").boolValue()) { require(negations > 0, "negation did not remove an existing warning"); }
        recordScalar("crw",crw); recordScalar("negations",negations);
        require(raw > accepted && accepted > 0,"no reception/acceptance distinction exercised");
        if (par("expectCancellation").boolValue()) {
            require(sentCancellations > 1 && cancellations > 0 && deferred == 0,"cancellation scenario not exercised");
        }
        if (par("expectDeferred").boolValue()) { require(deferred > 0,"no negation held in liveness run"); }
        recordScalar("assertionsPassed",1);
        recordScalar("raw",raw); recordScalar("accepted",accepted); recordScalar("deferred",deferred);
        recordScalar("cancellations",cancellations); recordScalar("sentCancellations",sentCancellations);
    }
};
Define_Module(DenmReceptionProbe);
