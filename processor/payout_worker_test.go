package processor_test

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/require"
)

var payoutReport = flag.String("payout-report", "", "write a synthetic payout worker timing report")

// An indiscriminate positive control measures worker timing and false challenges, never model accuracy.
type positiveControl struct{}

func (positiveControl) Evaluate(context.Context, processor.ClusterSnapshot) (processor.EvaluatorVerdict, error) {
	time.Sleep(500 * time.Millisecond)
	return processor.EvaluatorVerdict{MeanRisk: 0.8}, nil
}

func TestPayoutWorker(t *testing.T) {
	var result struct {
		Source  string                   `json:"source"`
		Reviews []processor.PayoutReview `json:"reviews"`
	}
	var file *os.File
	if *payoutReport != "" {
		var err error
		file, err = os.OpenFile(*payoutReport, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		require.NoError(t, err)
		defer func() { require.NoError(t, file.Close()) }()
	}
	result.Source = "positive_control"
	synctest.Test(t, func(t *testing.T) {
		result.Reviews = processor.ReplayPayoutWorker(t, positiveControl{})
	})
	require.Len(t, result.Reviews, 36)
	for _, r := range result.Reviews {
		require.True(t, r.Dispatched)
		require.NotNil(t, r.Risk)
		require.Equal(t, int64(500000), r.Duration)
	}
	if file != nil {
		require.NoError(t, json.NewEncoder(file).Encode(result))
	}
}
