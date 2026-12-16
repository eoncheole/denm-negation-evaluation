#include "artery/networking/AccessInterface.h"
#include "artery/networking/GeoNetPacket.h"
#include "artery/networking/GeoNetRequest.h"
#include "artery/utility/PointerCheck.h"
#include "artery/application/DeploymentAudit.h"
#include <omnetpp/checkandcast.h>
#include <omnetpp/csimplemodule.h>
#include <omnetpp/simutil.h>

using vanetza::access::DataRequest;
using vanetza::ChunkPacket;

namespace artery
{

AccessInterface::AccessInterface(omnetpp::cGate* gate) :
    mGateOut(notNullPtr(gate)),
    mModuleOut(omnetpp::check_and_cast<omnetpp::cSimpleModule*>(mGateOut->getOwnerModule()))
{
}

void AccessInterface::request(const DataRequest& request, std::unique_ptr<ChunkPacket> payload)
{

    omnetpp::cMethodCallContextSwitcher ctx(mModuleOut);
    ctx.methodCall("request");

    deployment::air(mModuleOut, request, *payload);
    GeoNetPacket* gn = new GeoNetPacket("GeoNet packet");
    gn->setPayload(std::move(payload));
    gn->setControlInfo(new GeoNetRequest(request));


    mModuleOut->send(gn, mGateOut);
}

}
