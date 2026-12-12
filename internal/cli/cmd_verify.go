package cli

import (
	"context"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/lint"
	"github.com/nomothetes/nomothetes/internal/verify"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// getenv reads the GitHub Actions environment. Tests replace it.
var getenv = os.Getenv

// newVerifyCmd is `nomo verify --changed BASE`, the required CI gate (design
// §6). It uses one read-only kubeconfig context per workspace cluster and,
// in a pull request, the GitHub API to read reviews (GITHUB_TOKEN).
func newVerifyCmd(a *App) *cobra.Command {
	var base, repoRoot string
	var minor int
	cmd := &cobra.Command{
		Use:   "verify --changed BASE",
		Short: "Verify changed policies against live clusters (the CI gate)",
		Args:  cobra.NoArgs,
		RunE: a.run(func(cmd *cobra.Command, args []string) error {
			if base == "" {
				return exitcode.Usagef("--changed BASE is required")
			}
			if strings.HasPrefix(base, "-") {
				return exitcode.Usagef("--changed takes a Git revision, not an option")
			}
			if err := checkCiliumMinor(minor); err != nil {
				return err
			}
			root, err := resolveRepoRoot(cmd.Context(), repoRoot, true)
			if err != nil {
				return err
			}
			gh, err := verify.GitHubFromEnv(getenv)
			if err != nil {
				return exitcode.New(exitcode.Environment, err)
			}
			opts := verify.Options{
				Changed: lint.ChangedOptions{Options: lint.Options{RepoRoot: root, Now: a.Now(), CiliumMinor: minor}, Base: base},
			}
			if gh != nil {
				opts.Reviews = gh
			}
			// One Kube per context for the whole run, a failure included, so
			// each context is built once and its error reported once.
			type built struct {
				k   *Kube
				err error
			}
			byContext := map[string]built{}
			var kubes []*Kube
			opts.Connect = func(_ context.Context, c workspace.Cluster) (verify.Cluster, error) {
				b, ok := byContext[c.Context]
				if !ok {
					b.k, b.err = a.NewKube(c.Context)
					byContext[c.Context] = b
					if b.err == nil {
						kubes = append(kubes, b.k)
					}
				}
				if b.err != nil {
					return nil, b.err
				}
				return kubeCluster{b.k}, nil
			}
			res, err := verify.Run(cmd.Context(), opts)
			if err != nil {
				return err
			}
			env := envelope.New("VerifyResult", envelope.Static, envelope.DataPathOffline)
			if res.ClusterRead {
				env.Evidence, env.DataPath = envelope.Reported, envelope.DataPathAPIServer
			}
			env.Items = changeItems(res.Changes)
			env.Findings = append(env.Findings, res.Findings...)
			// Errors first: AddServerMessage drops messages past
			// MaxServerMessages and JSON truncation drops the last ones
			// first, and the errors explain an exit 4.
			for _, e := range res.Errors {
				env.AddServerMessage(e)
			}
			for _, k := range kubes {
				k.Warnings.DrainInto(env)
			}
			env.SetExitFromFindings(a.FailOn)
			if len(res.Errors) > 0 && env.ExitCode != exitcode.Blocking {
				env.ExitCode = exitcode.Environment
			}
			// A check did not run when an environment problem occurred or the
			// live status could not be trusted (VER-001), whatever the exit code.
			env.Complete = len(res.Errors) == 0 && !slices.ContainsFunc(env.Findings, func(f findings.Finding) bool {
				return f.Code == findings.VER001
			})
			if err := writeBypassBanner(a, env); err != nil {
				return err
			}
			return a.Emit(env, changesTable(res.Changes))
		}),
	}
	cmd.Flags().StringVar(&base, "changed", "", "verify what changed since this Git revision (required), reading nomothetes.yaml and .nomo/ignore.yaml from it")
	cmd.Flags().StringVar(&repoRoot, "repo-root", "", "repository root (default: the Git top level of the working directory)")
	cmd.Flags().IntVar(&minor, "cilium-minor", 0, "Cilium minor whose CNP schema to use: 18, 19 or 20 (default: the newest)")
	return cmd
}

// kubeCluster is verify.Cluster over one kubeconfig context.
type kubeCluster struct{ k *Kube }

func (c kubeCluster) UID(ctx context.Context) (string, error) {
	return workspace.LiveClusterUID(ctx, c.k.Clientset.CoreV1())
}

func (c kubeCluster) GetPolicy(ctx context.Context, kind, namespace, name string) (v1alpha1.PolicyObject, error) {
	p := v1alpha1.NewPolicyObject(kind)
	if p == nil {
		return nil, nil
	}
	if err := c.k.Client.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, p); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return p, nil
}
