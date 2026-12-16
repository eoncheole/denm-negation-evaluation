#include "artery/application/den/Receiver.h"
#include "artery/application/den/ProtocolProfile.h"
#include <vanetza/common/its_aid.hpp>
#include <vanetza/security/decap_confirm.hpp>
#include <algorithm>

namespace artery { namespace den {

bool authorizedDenm(const DenmObject& object, const vanetza::btp::DataIndication& indication)
{
    if (indication.security_report != vanetza::security::DecapReport::Success ||
        !indication.its_aid || *indication.its_aid != vanetza::aid::DEN || !indication.permissions) {
        return false;
    }
    const auto& ssp = *indication.permissions;


    if (!((ssp.size() == 4 && ssp[0] == 1) || (ssp.size() == 5 && ssp[0] == 2))) {
        return false;
    }
    if (ssp[0] == 2 && (ssp[4] & 0x03)) { return false; }
    const auto* situation = object.asn1()->denm.situation;
    if (!situation) {



        return object.asn1()->denm.management.termination != nullptr;
    }
    static const long causes[] = {
        1, 2, 3, 6, 9, 10, 11, 12,
        14, 15, 17, 18, 19, 26, 27, 91,
        92, 93, 94, 95, 96, 97, 98, 99,
        5, 7, 28, 100, 4, 20
    };
    const auto found = std::find(std::begin(causes), std::end(causes), situation->eventType.causeCode);
    if (found == std::end(causes)) { return false; }
    const auto bit = static_cast<unsigned>(found - std::begin(causes));
    const auto octet = 1 + bit / 8;
    return octet < ssp.size() && (ssp[octet] & (0x80 >> (bit % 8)));
}

bool accepted(ReceptionResult result)
{
    return result == ReceptionResult::Inserted || result == ReceptionResult::Updated ||
        result == ReceptionResult::ErasedGenuine || result == ReceptionResult::ErasedForged;
}

ReceptionResult receiveAndNotify(Memory& memory, const DenmObject& object,
    const vanetza::btp::DataIndication& indication, bool requireSecurity,
    const std::function<void(const DenmObject&)>& notify, const std::function<void()>& expire)
{

    memory.drop();
    if (expire) { expire(); }
    if (object.asn1()->header.protocolVersion != en3026373v131::protocolVersion ||
        object.asn1()->header.messageID != en3026373v131::messageID) {
        return ReceptionResult::Discarded;
    }
    if (memory.expired(object)) { return ReceptionResult::Discarded; }
    if (requireSecurity && !authorizedDenm(object, indication)) {
        return ReceptionResult::SecurityRejected;
    }
    const auto result = memory.received(object);
    if (accepted(result)) { notify(object); }
    return result;
}

} }
