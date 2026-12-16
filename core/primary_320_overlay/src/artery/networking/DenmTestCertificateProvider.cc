#include "artery/networking/DenmTestCertificateProvider.h"
#include <vanetza/common/its_aid.hpp>
#include <boost/variant/get.hpp>

namespace artery {
DenmTestCertificateProvider::DenmTestCertificateProvider(const vanetza::Runtime& runtime, bool crw) :
    vanetza::security::NaiveCertificateProvider(runtime)
{
    using namespace vanetza::security;
    for (auto& attribute : m_own_certificate.subject_attributes) {
        auto* permissions = boost::get<std::list<ItsAidSsp>>(&attribute);
        if (!permissions) { continue; }
        for (auto& permission : *permissions) {
            if (permission.its_aid == vanetza::aid::DEN) {
                permission.service_specific_permissions = {1, 0, 0, static_cast<uint8_t>(crw ? 0x04 : 0x20)};
            }
        }
    }
    sign_authorization_ticket(m_own_certificate);
}
}
