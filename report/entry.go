package report

type SourceCandidate struct {
	Manifest string `json:"manifest"`
	Config   string `json:"config"`
	Source   string `json:"source"`
	Field    string `json:"field"`
	Start    int    `json:"byte_start"`
	End      int    `json:"byte_end"`
}
