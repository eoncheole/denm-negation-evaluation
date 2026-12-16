/*
 * Artery V2X Simulation Framework
 * Copyright 2018 Christina Obermaier
 * Licensed under GPLv2, see COPYING file for detailed license and warranty terms.
 */

#ifndef ARTERY_DEN_USECASE_H_
#define ARTERY_DEN_USECASE_H_

#include <omnetpp/csimplemodule.h>
#include <vanetza/asn1/denm.hpp>
#include <functional>

namespace artery
{

class DenmObject;
class DenService;
class StoryboardSignal;
class VehicleDataProvider;

namespace den
{
struct ActionID;

class UseCase : public omnetpp::cSimpleModule
{
public:





    virtual void check() = 0;





    virtual void indicate(const artery::DenmObject&) = 0;


    virtual void expire(const ActionID&) {}







    virtual void handleStoryboardTrigger(const StoryboardSignal&) = 0;

    void initialize(int) override;
    int numInitStages () const override { return 1; }

protected:
    using TriggeringCondition = std::function<bool(void)>;

    virtual vanetza::asn1::Denm createMessageSkeleton();

    DenService* mService = nullptr;
    const VehicleDataProvider* mVdp = nullptr;
};

}
}

#endif
