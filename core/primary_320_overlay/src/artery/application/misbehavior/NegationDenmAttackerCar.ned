package artery.application.misbehavior;

import artery.inet.Car;








module NegationDenmAttackerCar extends artery.inet.Car
{
    parameters:
        vanetza[*].dcc.typename = "NoRateControlDccEntity";
}
