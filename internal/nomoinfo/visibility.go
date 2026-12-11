package nomoinfo

// VisibilityTested records, per Cilium minor, whether the visibility spike
// passed (Capabilities.VisibilityTested). Work package M0.10 owns this table;
// until it lands no minor is tested.
var VisibilityTested = map[int]bool{}
