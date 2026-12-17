//go:build darwin && !ios

package sysproxy

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

// AcquireRill leases only the SOCKS proxy. An earlier lease must be released
// explicitly, including after a crash; never replace its original snapshot.
func AcquireRill(dataDir string, port int, bypass string) error {
	return rillNetwork(runRillNetwork).acquire(dataDir, port, bypass)
}

// ReleaseRill is safe to call on startup, even if Rill was never used.
func ReleaseRill(dataDir string) error {
	return rillNetwork(runRillNetwork).release(dataDir)
}

func (run rillNetwork) acquire(dir string, port int, bypass string) error {
	r := &rillRecord{Version: 1, Target: rillSOCKS{true, "127.0.0.1", port}, Bypass: ParseBypass(bypass)}
	if strings.TrimSpace(dir) == "" || !r.Target.valid() || !rillDomainsValid(r.Bypass) {
		return errors.New("invalid Rill proxy parameters")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	store, err := openRillStore(dir)
	if err != nil {
		return err
	}
	defer store.dir.Close()
	if previous, err := store.load(); err != nil {
		return err
	} else if previous != nil {
		return errors.New("release the existing Rill proxy first")
	}
	names, err := run.services()
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := run.conflicts(name); err != nil {
			return err
		}
		before, err := run.socks(name)
		if err != nil {
			return err
		}
		if before.Enabled {
			return fmt.Errorf("%s: SOCKS proxy already enabled", name)
		}
		domains, err := run.domains(name)
		if err != nil {
			return err
		}
		r.Services = append(r.Services, rillService{Name: name, Before: before, Domains: domains})
	}
	for i := range r.Services {
		if err := run.apply(store, r, &r.Services[i]); err != nil {
			return errors.Join(err, run.recover(store))
		}
	}
	return nil
}

func (run rillNetwork) checkSOCKS(name string, want rillSOCKS) error {
	got, err := run.socks(name)
	if err == nil && got != want {
		return fmt.Errorf("%s: unexpected SOCKS state", name)
	}
	return err
}

func (run rillNetwork) checkDomains(name string, want []string) error {
	got, err := run.domains(name)
	if err == nil && !slices.Equal(got, want) {
		return fmt.Errorf("%s: unexpected proxy bypass state", name)
	}
	return err
}

func (run rillNetwork) apply(store *rillStore, r *rillRecord, s *rillService) error {
	if err := run.conflicts(s.Name); err != nil {
		return err
	}
	if err := run.checkSOCKS(s.Name, s.Before); err != nil {
		return err
	}
	s.SOCKSPending = true
	if err := store.save(r); err != nil {
		return err
	}
	if err := run.setSOCKS(s.Name, r.Target); err != nil {
		return err
	}
	if err := run.checkSOCKS(s.Name, r.Target); err != nil {
		return err
	}
	if err := run.checkDomains(s.Name, s.Domains); err != nil {
		return err
	}
	if slices.Equal(s.Domains, r.Bypass) {
		return nil
	}
	s.DomainsPending = true
	if err := store.save(r); err != nil {
		return err
	}
	if err := run.setDomains(s.Name, r.Bypass); err != nil {
		return err
	}
	return run.checkDomains(s.Name, r.Bypass)
}

func (run rillNetwork) release(dir string) error {
	store, err := openRillStore(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer store.dir.Close()
	return run.recover(store)
}

func (run rillNetwork) recover(store *rillStore) error {
	r, err := store.load()
	if err != nil || r == nil {
		return err
	}
	var failures []error
	for i := len(r.Services) - 1; i >= 0; i-- {
		s := &r.Services[i]
		if s.SOCKSPending {
			if err := run.restoreSOCKS(store, r, s); err != nil {
				failures = append(failures, err)
			} else {
				s.SOCKSPending, s.Restoring = false, false
			}
		}
		if s.DomainsPending {
			if err := run.restoreDomains(r, s); err != nil {
				failures = append(failures, err)
			} else {
				s.DomainsPending = false
			}
		}
		if err := store.save(r); err != nil {
			failures = append(failures, err)
		}
	}
	if len(failures) != 0 {
		return errors.Join(failures...)
	}
	return os.Remove(store.path)
}

func (run rillNetwork) restoreSOCKS(store *rillStore, r *rillRecord, s *rillService) error {
	now, err := run.socks(s.Name)
	if err != nil {
		return err
	}
	// Setting the previous endpoint temporarily enables it. Journal that
	// intermediate state so a second crash can resume at the off command.
	intermediate := s.Before
	intermediate.Enabled = true
	if now == r.Target && now != intermediate {
		s.Restoring = true
		if err := store.save(r); err != nil {
			return err
		}
		if err := run.setSOCKS(s.Name, s.Before); err != nil {
			return err
		}
		now, err = run.socks(s.Name)
		if err != nil || now == s.Before {
			return err
		}
		if now == r.Target {
			return fmt.Errorf("%s: SOCKS restore did not take effect", s.Name)
		}
	}
	if now != intermediate || (!s.Restoring && now != r.Target) {
		return nil // externally replaced or disabled
	}
	if err := run.set("-setsocksfirewallproxystate", s.Name, "off"); err != nil {
		return err
	}
	return run.checkSOCKS(s.Name, s.Before)
}

func (run rillNetwork) restoreDomains(r *rillRecord, s *rillService) error {
	now, err := run.domains(s.Name)
	if err != nil || !slices.Equal(now, r.Bypass) {
		return err
	}
	if err := run.setDomains(s.Name, s.Domains); err != nil {
		return err
	}
	return run.checkDomains(s.Name, s.Domains)
}
