//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with this program.  If not, see http://www.gnu.org/licenses/.
//

package artery.application;

simple DenService like ItsG5Service
{
    parameters:
        @class(DenService);
        int warningCauseCode = default(94);
        string receptionAuditDirectory = default("");
        @signal[DenmSent](type=artery::DenmObject);
        @signal[DenmReceived](type=artery::DenmObject);
        @signal[DenmForgedErase](type=long);
        @signal[DenmInfoGap](type=double);
        @signal[DenmOriginalGap](type=double);
        @signal[DenmLivenessRefresh](type=double);

        @statistic[reception](source=DenmReceived; record=count,vector(denmActionId)?,vector(denmCauseCode)?);
        @statistic[transmission](source=DenmSent; record=count,vector(denmActionId)?,vector(denmCauseCode)?);

        @statistic[forgedErase](source=DenmForgedErase; record=count);
        @statistic[infoGap](source=DenmInfoGap; record=vector,mean,max,count);




        @statistic[originalGap](source=DenmOriginalGap;
            record=vector,histogram,mean,max,count);




        @statistic[livenessRefresh](source=DenmLivenessRefresh;
            record=vector,histogram,mean,max,count);



        bool rejectForgedTermination = default(false);







        bool livenessCheck = default(false);
        double livenessThreshold @unit(s) = default(3s);



        bool livenessExemptOriginator = default(false);




        string receiverModel = default("delete");




        bool requireDenmSecurity = default(true);
        @signal[DenmDeferred](type=artery::DenmObject);
        @signal[DenmAccepted](type=artery::DenmObject);
        @signal[DenmExpired](type=artery::DenmObject);
        @signal[DenmSecurityRejected](type=artery::DenmObject);
        @statistic[accepted](source=DenmAccepted; record=count);
        @statistic[securityRejected](source=DenmSecurityRejected; record=count);


        xml useCases;
}
