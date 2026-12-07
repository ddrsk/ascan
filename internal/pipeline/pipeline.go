package pipeline

import (
	"fmt"
	"time"
)

type Pipeline struct {
	stages []Stage
	ctx    *Context
}

func New(ctx *Context) *Pipeline {
	return &Pipeline{ctx: ctx}
}

func (p *Pipeline) AddStage(s Stage) {
	p.stages = append(p.stages, s)
}

func (p *Pipeline) Run() error {
	total := len(p.stages)
	p.ctx.Logger.Basef("pipeline started, stages=%d", total)

	for i, stage := range p.stages {
		if err := p.ctx.ControlError(); err != nil {
			return err
		}

		name := stage.Name()
		p.ctx.Logger.Basef("[%d/%d] stage started: %s", i+1, total, name)

		start := time.Now()
		if err := stage.Run(p.ctx); err != nil {
			return fmt.Errorf("stage %s failed: %w", name, err)
		}
		if err := p.ctx.ControlError(); err != nil {
			return err
		}

		p.ctx.Logger.Basef("[%d/%d] stage completed: %s, cost=%v", i+1, total, name, time.Since(start).Round(time.Millisecond))
	}

	p.ctx.Logger.Base("pipeline completed")
	return nil
}
