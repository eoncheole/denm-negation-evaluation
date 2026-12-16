#ifndef ARTERY_DEN_RECEIVER_H
#define ARTERY_DEN_RECEIVER_H

#include "artery/application/den/Memory.h"
#include <vanetza/btp/data_indication.hpp>

namespace artery { namespace den {



bool authorizedDenm(const DenmObject&, const vanetza::btp::DataIndication&);
bool accepted(ReceptionResult);



ReceptionResult receiveAndNotify(Memory&, const DenmObject&,
    const vanetza::btp::DataIndication&, bool requireSecurity,
    const std::function<void(const DenmObject&)>& notify,
    const std::function<void()>& expire = {});

} }
#endif
