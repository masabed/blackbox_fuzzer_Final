from .base import Detector
from .bola import BolaDetector
from .flow_logic import FlowLogicDetector
from .logic_param import LogicParamDetector
from .mass_assignment import MassAssignmentDetector
from .write_idor import WriteIdorDetector

ALL_DETECTORS = [BolaDetector, WriteIdorDetector, LogicParamDetector,
                 MassAssignmentDetector, FlowLogicDetector]

__all__ = ["Detector", "BolaDetector", "WriteIdorDetector",
           "LogicParamDetector", "MassAssignmentDetector", "FlowLogicDetector",
           "ALL_DETECTORS"]
