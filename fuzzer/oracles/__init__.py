from .base import Oracle, VerifyContext
from .differential import DifferentialOracle
from .invariant import InvariantOracle
from .logic import LogicOracle
from .privilege import PrivilegeOracle
from .write_idor import WriteIdorOracle

# vuln_class -> oracle (the only routing table; target-agnostic)
ORACLE_FOR_CLASS = {
    "bola": DifferentialOracle,
    "write_idor": WriteIdorOracle,
    "logic_param": InvariantOracle,
    "mass_assignment": PrivilegeOracle,
    "flow_logic": LogicOracle,
}

__all__ = ["Oracle", "VerifyContext", "DifferentialOracle", "InvariantOracle",
           "LogicOracle", "PrivilegeOracle", "WriteIdorOracle",
           "ORACLE_FOR_CLASS"]
