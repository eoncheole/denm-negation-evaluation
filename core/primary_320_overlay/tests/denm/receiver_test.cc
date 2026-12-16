#include "artery/application/den/Receiver.h"
#include "artery/application/den/ProtocolProfile.h"
#include "artery/application/Asn1PacketVisitor.h"
#include "artery/application/Timer.h"
#include "artery/networking/DenmTestCertificateProvider.h"
#include <omnetpp/csimulation.h>
#include <omnetpp/cnullenvir.h>
#include <vanetza/asn1/its/Termination.h>
#include <vanetza/common/manual_runtime.hpp>
#include <vanetza/common/stored_position_provider.hpp>
#include <vanetza/security/backend.hpp>
#include <vanetza/security/certificate_cache.hpp>
#include <vanetza/security/null_certificate_validator.hpp>
#include <vanetza/security/delegating_security_entity.hpp>
#include <vanetza/security/sign_header_policy.hpp>
#include <vanetza/security/static_certificate_provider.hpp>
#include <vanetza/security/header_field.hpp>
#include <vanetza/units/angle.hpp>
#include <vanetza/units/length.hpp>
#include <iostream>
#include <stdexcept>

using namespace artery;
using namespace artery::den;
using R = ReceptionResult;
using S = DenmState;
namespace vs = vanetza::security;
#define CHECK(x) do { if (!(x)) throw std::runtime_error(std::string(__FILE__) + ":" + std::to_string(__LINE__) + " " #x); } while (0)

omnetpp::cSimulation* simulation;
void at(double t) { simulation->setSimTime(omnetpp::SimTime(t)); }
long integer(const INTEGER_t& n) { long v; CHECK(asn_INTEGER2long(&n, &v) == 0); return v; }
DenmObject message(long ref=1000, long det=1000, long termination=-1, long sender=1, long validity=100, long cause=94)
{
    vanetza::asn1::Denm m;
    m->header.protocolVersion = en3026373v131::protocolVersion;
    m->header.messageID = en3026373v131::messageID;
    m->header.stationID = sender;
    auto& mgmt = m->denm.management;
    mgmt.actionID.originatingStationID = 1;
    mgmt.actionID.sequenceNumber = 7;
    CHECK(asn_long2INTEGER(&mgmt.referenceTime, ref) == 0);
    CHECK(asn_long2INTEGER(&mgmt.detectionTime, det) == 0);
    if (validity >= 0) { mgmt.validityDuration = vanetza::asn1::allocate<ValidityDuration_t>(); *mgmt.validityDuration = validity; }
    mgmt.eventPosition.altitude.altitudeValue = AltitudeValue_unavailable;
    mgmt.eventPosition.altitude.altitudeConfidence = AltitudeConfidence_unavailable;
    if (termination >= 0) { mgmt.termination = vanetza::asn1::allocate<Termination_t>(); *mgmt.termination = termination; }
    if (cause >= 0) {
        m->denm.situation = vanetza::asn1::allocate<SituationContainer_t>();
        m->denm.situation->eventType.causeCode = cause;
    }
    return DenmObject(m);
}

struct Fixture {
    Timer timer;
    Memory mem {timer};
    DenmObject original = message();
    artery::den::ActionID id {original.asn1()->denm.management.actionID};
    int notifications = 0;
    bool warning = false;
    vanetza::btp::DataIndication indication;
    Fixture() {
        at(10);
        mem.setReceiverModel(ReceiverModel::TextV231);
        mem.setLivenessThreshold(omnetpp::SimTime(3));
        indication.security_report = vs::DecapReport::Success;
        indication.its_aid = vanetza::aid::DEN;
        indication.permissions = vanetza::ByteBuffer {1, 0, 0, 0x20};
    }
    R receive(const DenmObject& m) {
        auto result = receiveAndNotify(mem, m, indication, true, [this](const DenmObject& accepted) {
            ++notifications;
            warning = accepted.asn1()->denm.management.termination == nullptr;
        }, [this]() {
            for (const auto& expired : mem.takeExpired()) { (void) expired; warning = false; }
        });
        return result;
    }
    const Reception& stored() { CHECK(mem.find(id)); return *mem.find(id); }
    void insert() { CHECK(receive(original) == R::Inserted); }
    void live() { mem.setLivenessCheck(true); insert(); }
};

void missing_and_expired() {
    Fixture f;
    CHECK(f.receive(message(1000, 1000, 1, 2, 100, -1)) == R::Discarded);
    CHECK(f.receive(message(1000, 1000, -1, 1, 1)) == R::Discarded);
    CHECK(f.mem.size() == 0 && f.notifications == 0 && !f.warning);
    f.insert();
    CHECK(f.receive(message(5000, 5000, 1, 2, 1, -1)) == R::Discarded);
    CHECK(f.warning && f.stored().state == S::Active);
}
void expiry_before_action_id_reuse() {
    Fixture f; f.receive(message(1000,1000,-1,1,10));
    at(12);
    CHECK(f.receive(message(12000,12000)) == R::Inserted);
    CHECK(f.warning && f.notifications == 2);
}
void independent_time_regressions() {
    Fixture f; f.insert();
    CHECK(f.receive(message(999, 2000)) == R::Discarded);
    CHECK(f.receive(message(2000, 999)) == R::Discarded);
    CHECK(f.notifications == 1);
    f.mem.setReceiverModel(ReceiverModel::FigureV231);
    CHECK(f.receive(message(999, 2000)) == R::Updated);
}
void repetition_and_state_change() {
    Fixture f; f.insert();
    CHECK(f.receive(f.original) == R::Ignored && f.notifications == 1);
    auto neg = message(1000, 1000, 1, 2, 100, -1);
    CHECK(f.receive(neg) == R::ErasedForged && !f.warning);
    CHECK(f.receive(neg) == R::Ignored && f.notifications == 2);

    CHECK(f.receive(f.original) == R::Updated && f.warning);
    CHECK(f.receive(message(1000, 1000, 0, 1, 100, -1)) == R::ErasedGenuine);
    CHECK(f.receive(message(1000, 1000, 0, 1, 100, -1)) == R::Ignored);
}
void negation_retention_and_recovery() {
    Fixture f; f.insert();
    CHECK(f.receive(message(1000, 5000, 1, 2, 30, -1)) == R::ErasedForged);
    CHECK(f.stored().state == S::Negated && !f.warning);
    CHECK(f.receive(f.original) == R::Discarded);
    CHECK(f.receive(message(2000, 2000)) == R::Discarded);
    CHECK(f.notifications == 2 && !f.warning);
    CHECK(f.receive(message(6000, 6000)) == R::Updated);
    CHECK(f.stored().state == S::Active && f.warning);
}
void termination_storage_and_expiry() {
    Fixture f; f.insert();
    f.receive(message(7000, 5000, 0, 1, 12, -1));
    const auto& m = (*f.stored().message)->denm.management;
    CHECK(integer(m.referenceTime) == 7000 && integer(m.detectionTime) == 5000);
    CHECK(*m.validityDuration == 12 && *m.termination == 0);
    CHECK(countTaiMilliseconds(f.stored().expiry()) == 17000);
    at(17); f.mem.drop(); CHECK(f.mem.size() == 1);
    at(17.001); f.mem.drop(); CHECK(f.mem.size() == 0);
    CHECK(f.mem.takeExpired().size() == 1);
    Fixture g; g.receive(message(1000, 1000, -1, 1, -1));
    CHECK(countTaiMilliseconds(g.stored().expiry()) == 601000);
}
void pending_and_cancellation() {
    Fixture f; f.live(); at(11);
    CHECK(f.receive(message(1000, 11000, 1, 2, 20, -1)) == R::DeferredForged);
    CHECK(f.mem.pendingTerminations() == 1 && f.warning);
    CHECK(integer((*f.stored().message)->denm.management.detectionTime) == 1000);
    CHECK(integer((*f.stored().pending_message)->denm.management.detectionTime) == 11000);
    CHECK(f.receive(message(11000, 11000, 0, 1, 40, -1)) == R::ErasedGenuine);
    CHECK(f.mem.pendingTerminations() == 0 && f.stored().state == S::Cancelled && !f.warning);
    at(20); CHECK(f.mem.evaluatePendingTerminations().empty());
}
void repeated_negation_does_not_reset_silence() {
    Fixture f; f.live(); auto neg = message(1000, 11000, 1, 2, 20, -1);
    at(11); CHECK(f.receive(neg) == R::DeferredForged);
    at(12); CHECK(f.receive(neg) == R::Ignored);
    CHECK(f.stored().last_original == omnetpp::SimTime(10));
    at(12.999); CHECK(f.mem.evaluatePendingTerminations().empty());
    at(13); auto done = f.mem.evaluatePendingTerminations();
    CHECK(done.size() == 1 && done[0].message && f.stored().state == S::Negated);
    CHECK(integer((*f.stored().message)->denm.management.detectionTime) == 11000);
    CHECK(countTaiMilliseconds(f.stored().expiry()) == 31000);
    CHECK(f.mem.pendingTerminations() == 0);
}
void repeated_original_clears_pending() {
    Fixture f; f.live(); at(11);
    f.receive(message(1000, 11000, 1, 2, 20, -1));
    at(12); CHECK(f.receive(f.original) == R::Ignored);
    CHECK(f.mem.pendingTerminations() == 0 && f.stored().last_original == omnetpp::SimTime(12));
    CHECK(f.notifications == 1 && f.warning);
    at(20); CHECK(f.mem.evaluatePendingTerminations().empty());
}
void pending_replacement_and_expired_candidate() {
    Fixture f; f.live(); at(11);
    CHECK(f.receive(message(1000,11000,1,2,1,-1)) == R::DeferredForged);
    at(11.5); CHECK(f.receive(message(1000,11000,1,2,90,-1)) == R::Ignored);
    CHECK(f.stored().pending_since == omnetpp::SimTime(11));
    CHECK(*(*f.stored().pending_message)->denm.management.validityDuration == 1);
    at(12.1);


    CHECK(f.receive(message(1000,10500,1,2,20,-1)) == R::DeferredForged);
    CHECK(f.stored().pending_since == omnetpp::SimTime(12.1));
    at(12.5); CHECK(f.receive(message(1000,12000,1,2,20,-1)) == R::DeferredForged);
    CHECK(f.stored().last_original == omnetpp::SimTime(10));
    at(13); CHECK(f.mem.evaluatePendingTerminations().size() == 1);
    CHECK(integer((*f.stored().message)->denm.management.detectionTime) == 12000);
}
void kaf_and_third_party_limits() {
    Fixture f; f.live(); at(11);
    f.receive(message(1000,11000,1,2,20,-1));
    at(12); CHECK(f.receive(message(1000,1000,-1,3)) == R::Ignored);
    CHECK(f.mem.pendingTerminations() == 0 && f.stored().last_original == omnetpp::SimTime(12));

    CHECK(f.receive(message(12000,12000,-1,3)) == R::Updated);
    CHECK(f.warning);
}
void header_id_hold_bypass_limit() {


    Fixture distinct; distinct.live(); at(11);
    CHECK(distinct.receive(message(1000,11000,1,2,100,-1)) == R::DeferredForged);
    CHECK(distinct.warning && distinct.mem.pendingTerminations() == 1);
    Fixture equal; equal.live(); at(11);
    CHECK(equal.receive(message(1000,11000,1,1,100,-1)) == R::ErasedGenuine);
    CHECK(!equal.warning && equal.stored().state == S::Negated);
    CHECK(equal.mem.pendingTerminations() == 0);
}

void release1_compatibility_guard() {
    Fixture f;

    CHECK(f.original.asn1()->header.protocolVersion == 2);
    CHECK(f.original.asn1()->header.messageID == 1);
    const long unsupportedVersions[] = {0, 1, 3, 255};
    for (long version : unsupportedVersions) {
        auto unsupported = f.original.asn1();
        unsupported->header.protocolVersion = version;
        vanetza::asn1::Denm decoded;
        CHECK(decoded.decode(unsupported.encode()));
        CHECK(decoded->header.protocolVersion == version);
        CHECK(f.receive(DenmObject(decoded)) == R::Discarded);
    }
    auto wrongType = f.original.asn1();
    wrongType->header.messageID = 2;
    vanetza::asn1::Denm decodedWrongType;
    CHECK(decodedWrongType.decode(wrongType.encode()));
    CHECK(decodedWrongType->header.messageID == 2);
    CHECK(f.receive(DenmObject(decodedWrongType)) == R::Discarded);
    CHECK(f.mem.size() == 0 && f.notifications == 0);
    f.insert();
}

void release1_protocol_wire_roundtrip() {
    Fixture f;
    const auto bytes = f.original.asn1().encode();
    CHECK(bytes.size() >= 2 && bytes[0] == 2 && bytes[1] == 1);
    vanetza::asn1::Denm decoded;
    CHECK(decoded.decode(bytes));
    CHECK(decoded->header.protocolVersion == 2);
    CHECK(decoded->header.messageID == 1);
    CHECK(decoded->header.stationID == 1);
    CHECK(integer(decoded->denm.management.referenceTime) == 1000);
    CHECK(integer(decoded->denm.management.detectionTime) == 1000);
    CHECK(f.receive(DenmObject(decoded)) == R::Inserted);
    CHECK(f.mem.size() == 1 && f.notifications == 1 && f.warning);
}
void update_clears_pending() {
    Fixture f; f.live(); at(11);
    f.receive(message(1000, 11000, 1, 2, 20, -1));
    at(12); CHECK(f.receive(message(12000, 12000)) == R::Updated);
    CHECK(f.mem.pendingTerminations() == 0 && f.warning);
}
void pending_expiry_and_event_expiry() {
    Fixture f; f.live(); at(11);
    f.receive(message(1000, 11000, 1, 2, 1, -1));
    at(13); CHECK(f.mem.evaluatePendingTerminations().empty());
    CHECK(f.mem.pendingTerminations() == 0 && f.stored().state == S::Active);
    Fixture g; g.mem.setLivenessCheck(true);
    CHECK(g.receive(message(1000, 1000, -1, 1, 10)) == R::Inserted);
    at(10.5); CHECK(g.receive(message(1000, 10500, 1, 2, 50, -1)) == R::DeferredForged);
    at(12); CHECK(g.mem.evaluatePendingTerminations().empty()); CHECK(g.mem.size() == 0);
    CHECK(g.mem.takeExpired().size() == 1);
}
void invalid_traffic_cannot_refresh_liveness() {
    Fixture f; f.live(); at(11);
    f.receive(message(1000, 11000, 1, 2, 20, -1));
    at(12);
    CHECK(f.receive(message(999, 1000)) == R::Discarded);
    CHECK(f.receive(message(12000, 1000, -1, 1, 1)) == R::Discarded);
    f.indication.security_report = vs::DecapReport::False_Signature;
    CHECK(f.receive(f.original) == R::SecurityRejected);
    CHECK(f.mem.pendingTerminations() == 1 && f.stored().last_original == omnetpp::SimTime(10));
    at(13); CHECK(f.mem.evaluatePendingTerminations().size() == 1);
}
void authorization_and_application_gate() {
    Fixture f;
    f.indication.security_report = vs::DecapReport::False_Signature;
    CHECK(f.receive(f.original) == R::SecurityRejected && !f.warning);
    f.indication.security_report = vs::DecapReport::Success;
    f.indication.permissions = vanetza::ByteBuffer {1, 0, 0, 0};
    CHECK(f.receive(f.original) == R::SecurityRejected && f.notifications == 0);
    f.indication.permissions = vanetza::ByteBuffer {1, 0, 0};
    CHECK(f.receive(f.original) == R::SecurityRejected);
    f.indication.permissions = vanetza::ByteBuffer {1, 0, 0, 0x20};
    f.indication.its_aid = vanetza::aid::CA;
    CHECK(f.receive(f.original) == R::SecurityRejected);
    f.indication.its_aid = vanetza::aid::DEN; f.insert();
    f.indication.permissions = vanetza::ByteBuffer {1, 0, 0, 0};

    CHECK(f.receive(message(1000, 5000, 1, 2, 100, -1)) == R::ErasedForged);
    CHECK(!f.warning && f.notifications == 2);
}
void ssp_versions_and_mapping() {
    Fixture f;
    const long causes[] = {1,2,3,6,9,10,11,12,14,15,17,18,19,26,27,91,92,93,94,95,96,97,98,99,5,7,28,100,4,20};
    for (unsigned i=0; i<30; ++i) {
        vanetza::ByteBuffer bits {2,0,0,0,0}; bits[1+i/8] = 0x80 >> (i%8);
        f.indication.permissions = bits;
        CHECK(authorizedDenm(message(1000,1000,-1,1,100,causes[i]), f.indication));
        CHECK(!authorizedDenm(message(1000,1000,-1,1,100,causes[(i+1)%30]), f.indication));
    }
    f.indication.permissions = vanetza::ByteBuffer {2,0,0,0x20,0};
    CHECK(authorizedDenm(f.original, f.indication));
    f.indication.permissions = vanetza::ByteBuffer {0}; CHECK(!authorizedDenm(f.original, f.indication));
    f.indication.permissions = vanetza::ByteBuffer {3,0,0,0x20,0}; CHECK(!authorizedDenm(f.original, f.indication));
}
void legacy_comparison() {
    Fixture f; f.mem.setReceiverModel(ReceiverModel::Delete);
    CHECK(f.mem.received(f.original) == R::Inserted);
    CHECK(f.mem.received(message(1000,5000,1,2,100,-1)) == R::ErasedForged);
    CHECK(f.mem.size() == 0 && f.mem.received(f.original) == R::Inserted);
    Fixture g; g.mem.setReceiverModel(ReceiverModel::Text);
    g.mem.received(g.original); g.mem.received(message(1000,5000,1,2,100,-1));
    CHECK(integer((*g.stored().message)->denm.management.detectionTime) == 1000);
    CHECK(g.mem.received(message(2000,2000)) == R::Updated);
}
void btp_propagates_verification() {
    vanetza::geonet::DataIndication gn {};
    gn.security_report = vs::DecapReport::False_Signature;
    gn.its_aid = vanetza::aid::DEN; gn.permissions = vanetza::ByteBuffer {1,0,0,0x20};
    vanetza::btp::DataIndication a(gn, vanetza::btp::HeaderA {}), b(gn, vanetza::btp::HeaderB {});
    CHECK(a.security_report == gn.security_report && b.security_report == gn.security_report);
    CHECK(!authorizedDenm(message(), b));
    CHECK(vanetza::btp::DataIndication().security_report == vs::DecapReport::Unsigned_Message);
}
void signature_profile(bool crw) {
    using namespace vanetza;
    ManualRuntime rt(Clock::at("2016-03-07 08:23"));
    auto backend = vs::create_backend("CryptoPP"); CHECK(backend);
    DenmTestCertificateProvider cert(rt, crw);
    vs::NullCertificateValidator validator; validator.certificate_check_result(vs::CertificateValidity::valid());
    vs::CertificateCache cache(rt);
    StoredPositionProvider pos;
    PositionFix fix;
    fix.latitude = 49.0 * units::degree; fix.longitude = 8.0 * units::degree;
    fix.confidence.semi_major = 25.0 * units::si::meter; fix.confidence.semi_minor = 25.0 * units::si::meter;
    pos.position_fix(fix);
    vs::DefaultSignHeaderPolicy policy(rt,pos);
    vs::DelegatingSecurityEntity security(vs::straight_sign_service(cert,*backend,policy),
        vs::straight_verify_service(rt,cert,validator,*backend,cache,policy,pos));
    auto sign = [&](const DenmObject& obj) {
        vs::EncapRequest req; ChunkPacket payload;
        payload[OsiLayer::Application] = obj.asn1().encode();
        req.plaintext_payload = payload; req.its_aid = aid::DEN;
        return security.encapsulate_packet(std::move(req)).sec_packet;
    };
    auto original = message(1000,1000,-1,1,100,crw ? 97 : 94);
    const auto originalBytes = original.asn1().encode();
    CHECK(originalBytes.size() >= 2 && originalBytes[0] == 2 && originalBytes[1] == 1);
    auto secured = sign(original);
    auto valid = security.decapsulate_packet(vs::DecapRequest(secured));
    CHECK(valid.report == vs::DecapReport::Success);
    CHECK(valid.permissions == (ByteBuffer {1,0,0,static_cast<uint8_t>(crw ? 0x04 : 0x20)}));
    Asn1PacketVisitor<vanetza::asn1::Denm> originalVisitor;
    const auto* decodedOriginal = boost::apply_visitor(originalVisitor, valid.plaintext_payload);
    CHECK(decodedOriginal);
    CHECK((*decodedOriginal)->header.protocolVersion == 2);
    CHECK((*decodedOriginal)->header.messageID == 1);
    Fixture f;
    f.indication.security_report = valid.report; f.indication.its_aid = valid.its_aid;
    f.indication.permissions = valid.permissions;
    CHECK(f.receive(DenmObject(originalVisitor.shared_wrapper)) == R::Inserted);


    const long unsupportedVersions[] = {1, 3};
    for (long version : unsupportedVersions) {
        auto unsupported = original.asn1();
        unsupported->header.protocolVersion = version;
        auto signedUnsupported = sign(DenmObject(unsupported));
        auto verifiedUnsupported = security.decapsulate_packet(vs::DecapRequest(signedUnsupported));
        CHECK(verifiedUnsupported.report == vs::DecapReport::Success);
        Asn1PacketVisitor<vanetza::asn1::Denm> unsupportedVisitor;
        const auto* decodedUnsupported = boost::apply_visitor(unsupportedVisitor, verifiedUnsupported.plaintext_payload);
        CHECK(decodedUnsupported);
        CHECK((*decodedUnsupported)->header.protocolVersion == version);
        f.indication.security_report = verifiedUnsupported.report;
        f.indication.its_aid = verifiedUnsupported.its_aid;
        f.indication.permissions = verifiedUnsupported.permissions;
        CHECK(f.receive(DenmObject(unsupportedVisitor.shared_wrapper)) == R::Discarded);
        CHECK(f.notifications == 1 && f.warning);
        CHECK(integer((*f.stored().message)->denm.management.referenceTime) == 1000);
        CHECK(integer((*f.stored().message)->denm.management.detectionTime) == 1000);
    }

    auto accident = message(2000,2000,-1,1,100,2);
    auto signedAccident = sign(accident);
    auto verifiedAccident = security.decapsulate_packet(vs::DecapRequest(signedAccident));
    CHECK(verifiedAccident.report == vs::DecapReport::Success);
    f.indication.security_report = verifiedAccident.report;
    f.indication.permissions = verifiedAccident.permissions;
    CHECK(f.receive(accident) == R::SecurityRejected);
    secured.header_field<vs::HeaderFieldType::Its_Aid>()->set(42);
    auto invalid = security.decapsulate_packet(vs::DecapRequest(secured));
    CHECK(invalid.report == vs::DecapReport::False_Signature);
    f.indication.security_report = invalid.report;
    CHECK(f.receive(message(2000,2000,1,2,100,-1)) == R::SecurityRejected);
    CHECK(f.warning && f.notifications == 1);
    auto dummy = vs::dummy_verify_service(vs::VerificationReport::Success, vs::CertificateValidity::valid());
    CHECK(dummy(vs::VerifyRequest(secured)).report == vs::VerificationReport::Success);


    auto receiveSigned = [&](const DenmObject& outgoing, R expected, S state, bool warning, int notifications) {
        const auto bytes = outgoing.asn1().encode();
        CHECK(bytes.size() >= 2 && bytes[0] == 2 && bytes[1] == 1);
        auto signedMessage = sign(outgoing);
        auto verified = security.decapsulate_packet(vs::DecapRequest(signedMessage));
        CHECK(verified.report == vs::DecapReport::Success);
        CHECK(verified.its_aid == aid::DEN && verified.permissions == valid.permissions);
        Asn1PacketVisitor<vanetza::asn1::Denm> visitor;
        const auto* decoded = boost::apply_visitor(visitor, verified.plaintext_payload);
        CHECK(decoded);
        CHECK((*decoded)->header.protocolVersion == 2 && (*decoded)->header.messageID == 1);
        f.indication.security_report = verified.report; f.indication.its_aid = verified.its_aid;
        f.indication.permissions = verified.permissions;
        CHECK(f.receive(DenmObject(visitor.shared_wrapper)) == expected);
        CHECK(f.stored().state == state && f.warning == warning && f.notifications == notifications);
        const auto& stored = (*f.stored().message)->denm.management;
        const auto& transmitted = outgoing.asn1()->denm.management;
        CHECK(integer(stored.referenceTime) == integer(transmitted.referenceTime));
        CHECK(integer(stored.detectionTime) == integer(transmitted.detectionTime));
    };
    receiveSigned(message(2000,2000,-1,1,100,crw ? 97 : 94), R::Updated, S::Active, true, 2);
    receiveSigned(message(2000,5000,1,2,100,-1), R::ErasedForged, S::Negated, false, 3);
    receiveSigned(message(6000,6000,0,1,100,-1), R::ErasedGenuine, S::Cancelled, false, 4);
}

void actual_signature_and_ssp() { signature_profile(false); }
void crw_signature_and_ssp() { signature_profile(true); }

int main(int argc, char** argv) {
    omnetpp::SimTime::setScaleExp(-6);
    omnetpp::cSimulation sim("denm-tests", new omnetpp::cNullEnvir(0,nullptr,nullptr));
    simulation = &sim; omnetpp::cSimulation::setActiveSimulation(&sim);
    int failures=0, executed=0;
    const bool lifecycleOnly = argc == 2 && std::string(argv[1]) == "--lifecycle";
    const std::pair<const char*, void(*)()> cases[] = {
        {"expiry_before_action_id_reuse", expiry_before_action_id_reuse},
        {"missing_and_expired", missing_and_expired}, {"independent_time_regressions", independent_time_regressions},
        {"repetition_and_state_change", repetition_and_state_change}, {"negation_retention_and_recovery", negation_retention_and_recovery},
        {"termination_storage_and_expiry", termination_storage_and_expiry}, {"pending_and_cancellation", pending_and_cancellation},
        {"repeated_negation_does_not_reset_silence", repeated_negation_does_not_reset_silence},
        {"repeated_original_clears_pending", repeated_original_clears_pending}, {"update_clears_pending", update_clears_pending},
        {"pending_replacement_and_expired_candidate", pending_replacement_and_expired_candidate},
        {"kaf_and_third_party_limits", kaf_and_third_party_limits},
        {"header_id_hold_bypass_limit", header_id_hold_bypass_limit},
        {"release1_compatibility_guard", release1_compatibility_guard},
        {"release1_protocol_wire_roundtrip", release1_protocol_wire_roundtrip},
        {"pending_expiry_and_event_expiry", pending_expiry_and_event_expiry}, {"invalid_traffic_cannot_refresh_liveness", invalid_traffic_cannot_refresh_liveness},
        {"authorization_and_application_gate", authorization_and_application_gate}, {"ssp_versions_and_mapping", ssp_versions_and_mapping},
        {"legacy_comparison", legacy_comparison}, {"btp_propagates_verification", btp_propagates_verification},
        {"actual_signature_and_ssp", actual_signature_and_ssp},
        {"crw_signature_and_ssp", crw_signature_and_ssp}
    };
    for (const auto& test : cases) {
        const std::string name(test.first);
        if (lifecycleOnly && name != "negation_retention_and_recovery" &&
            name != "termination_storage_and_expiry" && name != "independent_time_regressions" &&
            name != "pending_expiry_and_event_expiry" && name != "repetition_and_state_change") { continue; }
        ++executed;
        try { test.second(); std::cout << "PASS " << test.first << '\n'; }
        catch (const std::exception& e) { ++failures; std::cerr << "FAIL " << test.first << ": " << e.what() << '\n'; }
    }
    omnetpp::cSimulation::setActiveSimulation(nullptr);
    std::cout << "cases=" << executed << " failures=" << failures << '\n';
    return failures ? 1 : 0;
}
