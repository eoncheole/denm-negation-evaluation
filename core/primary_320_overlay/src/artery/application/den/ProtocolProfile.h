#ifndef ARTERY_DEN_PROTOCOL_PROFILE_H
#define ARTERY_DEN_PROTOCOL_PROFILE_H

#include <vanetza/asn1/its/ItsPduHeader.h>

namespace artery { namespace den {




namespace en3026373v131 {
constexpr long protocolVersion = 2;
constexpr long messageID = ItsPduHeader__messageID_denm;
}

} }
#endif
