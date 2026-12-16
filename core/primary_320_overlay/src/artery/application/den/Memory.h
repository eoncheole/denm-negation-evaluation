/*
 * Artery V2X Simulation Framework
 * Copyright 2016-2017 Raphael Riebl
 * Licensed under GPLv2, see COPYING file for detailed license and warranty terms.
 */

#ifndef ARTERY_DEN_MEMORY_H_NNPEDDM9
#define ARTERY_DEN_MEMORY_H_NNPEDDM9

#include "artery/application/DenmObject.h"
#include <boost/multi_index_container.hpp>
#include <boost/multi_index/mem_fun.hpp>
#include <boost/multi_index/ordered_index.hpp>
#include <boost/range/iterator_range_core.hpp>
#include <omnetpp/simtime.h>
#include <vanetza/asn1/denm.hpp>
#include <vanetza/common/clock.hpp>
#include <functional>
#include <memory>
#include <vector>

namespace artery
{

class Timer;

namespace den
{

struct ActionID
{
    ActionID(const ActionID_t&);

    uint32_t station_id;
    uint16_t sequence_number;
};

bool operator<(const ActionID&, const ActionID&);
bool operator==(const ActionID&, const ActionID&);

enum class DenmState { Active, Cancelled, Negated };

enum class ReceiverModel { Delete, Text, Figure, TextV231, FigureV231 };

struct Reception
{
    Reception(const DenmObject&);

    omnetpp::SimTime timestamp;
    std::shared_ptr<const vanetza::asn1::Denm> message;















    omnetpp::SimTime last_original;
    bool termination_pending = false;
    bool termination_forged = false;

    DenmState state = DenmState::Active;


    std::shared_ptr<const vanetza::asn1::Denm> pending_message;
    omnetpp::SimTime pending_since;

    vanetza::Clock::time_point expiry() const;
    ActionID action_id() const;
    CauseCode cause_code() const;
};









enum class ReceptionResult
{
    Ignored,
    Inserted,
    Updated,
    Discarded,
    ErasedGenuine,
    ErasedForged,
    RejectedForged,
    DeferredForged,
    SecurityRejected,
    DeferredGenuine
};

class Memory
{
    struct by_action_id {};
    struct by_expiry {};
    struct by_cause_code {};

    using container_type = boost::multi_index_container<Reception,
        boost::multi_index::indexed_by<
            boost::multi_index::ordered_unique<
                boost::multi_index::tag<by_action_id>,
                boost::multi_index::const_mem_fun<Reception, ActionID, &Reception::action_id>>,
            boost::multi_index::ordered_non_unique<
                boost::multi_index::tag<by_expiry>,
                boost::multi_index::const_mem_fun<Reception, vanetza::Clock::time_point, &Reception::expiry>>,
            boost::multi_index::ordered_non_unique<
                boost::multi_index::tag<by_cause_code>,
                boost::multi_index::const_mem_fun<Reception, CauseCode, &Reception::cause_code>>
        >>;
public:
    using cause_code_iterator = decltype(container_type().get<by_cause_code>().begin());





    struct MaturedTermination
    {
        ActionID action_id;
        bool forged;
        std::shared_ptr<const vanetza::asn1::Denm> message;
    };

    Memory(const Timer&);

    ReceptionResult received(const DenmObject&);
    void drop();
    bool corrected() const { return m_receiver_model == ReceiverModel::TextV231 ||
                                   m_receiver_model == ReceiverModel::FigureV231; }
    const Reception* find(const ActionID&) const;
    bool expired(const DenmObject&) const;
    std::vector<Reception> takeExpired();
    unsigned count(CauseCode) const;
    boost::iterator_range<cause_code_iterator> messages(CauseCode) const;





    std::size_t size() const { return m_container.size(); }





    std::size_t pendingTerminations() const;





    void setRejectForgedTermination(bool b) { m_reject_forged_termination = b; }








    void setLivenessCheck(bool b) { m_liveness_check = b; }
    void setLivenessThreshold(omnetpp::SimTime t) { m_liveness_threshold = t; }








    void setLivenessExemptOriginator(bool b) { m_liveness_exempt_originator = b; }






    void setReceiverModel(ReceiverModel m) { m_receiver_model = m; }









    void setLivenessRefreshCallback(std::function<void(omnetpp::SimTime, bool)> cb)
    {
        m_liveness_refresh_cb = std::move(cb);
    }






    std::vector<MaturedTermination> evaluatePendingTerminations();

private:
    ReceptionResult receivedV231(const DenmObject&);
    std::vector<MaturedTermination> evaluatePendingV231();
    std::vector<Reception> m_expired;
    const Timer& m_timer;
    container_type m_container;
    bool m_reject_forged_termination = false;
    bool m_liveness_check = false;
    bool m_liveness_exempt_originator = false;
    ReceiverModel m_receiver_model = ReceiverModel::Delete;
    omnetpp::SimTime m_liveness_threshold;
    std::function<void(omnetpp::SimTime, bool)> m_liveness_refresh_cb;
};

}
}

#endif
