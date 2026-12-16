#ifndef ARTERY_DENM_TEST_CERTIFICATE_PROVIDER_H
#define ARTERY_DENM_TEST_CERTIFICATE_PROVIDER_H

#include <vanetza/security/naive_certificate_provider.hpp>

namespace artery {



class DenmTestCertificateProvider : public vanetza::security::NaiveCertificateProvider
{
public:
    explicit DenmTestCertificateProvider(const vanetza::Runtime&, bool crw = false);
};
}
#endif
