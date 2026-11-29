import React from "react";
import styled, { keyframes } from "styled-components";

const blinkCursor = keyframes`
  50% {
    border-right-color: transparent;
  }
`;

const typeAndDelete = keyframes`
  0%, 10% {
    width: 0;
  }
  45%, 55% {
    width: var(--typing-width, 6.2em);
  }
  90%, 100% {
    width: 0;
  }
`;

const StyledWrapper = styled.div`
  display: grid;
  place-items: center;

  .terminal-loader {
    position: relative;
    box-sizing: border-box;
    width: 12em;
    min-height: 5.8em;
    overflow: hidden;
    padding: 1.75em 1em 0.85em;
    border: 1px solid var(--loader-line, #3b5b39);
    border-radius: 8px;
    background: var(--loader-bg, #111610);
    color: var(--loader-text, #a8f05f);
    box-shadow: 4px 4px 0 var(--ink, #11130f);
    font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
    font-size: 0.95em;
  }

  .terminal-header {
    position: absolute;
    inset: 0 0 auto;
    box-sizing: border-box;
    height: 1.5em;
    padding: 0 0.5em;
    border-bottom: 1px solid var(--loader-header-line, #37442f);
    background: var(--loader-header-bg, #1c261a);
  }

  .terminal-title {
    float: left;
    color: var(--loader-header-text, #edf3e7);
    font-size: 0.82em;
    line-height: 1.8em;
  }

  .terminal-controls {
    float: right;
    padding-top: 0.38em;
  }

  .control {
    display: inline-block;
    width: 0.55em;
    height: 0.55em;
    margin-left: 0.32em;
    border-radius: 50%;
    background: #718077;
  }

  .control.close {
    background: #e35b55;
  }

  .control.minimize {
    background: #e5c42f;
  }

  .control.maximize {
    background: #53bd55;
  }

  .text {
    display: inline-block;
    max-width: 100%;
    overflow: hidden;
    border-right: 0.16em solid currentColor;
    white-space: nowrap;
    animation: ${typeAndDelete} 4s steps(var(--typing-steps, 11)) infinite,
      ${blinkCursor} 0.5s step-end infinite alternate;
    margin-top: 0.45em;
  }

  @media (prefers-reduced-motion: reduce) {
    .text {
      width: var(--typing-width, 6.2em);
      border-right-color: transparent;
      animation: none;
    }
  }
`;

function Loader({ label = "Loading..." }) {
  const style = { "--typing-width": Math.min(9.8, Math.max(2, label.length * 0.56)) + "em", "--typing-steps": label.length };
  return (
    <StyledWrapper style={style}>
      <div className="terminal-loader" role="status" aria-live="polite" aria-label={label}>
        <div className="terminal-header" aria-hidden="true">
          <div className="terminal-title">Status</div>
          <div className="terminal-controls">
            <div className="control close" />
            <div className="control minimize" />
            <div className="control maximize" />
          </div>
        </div>
        <div className="text" aria-hidden="true">{label}</div>
      </div>
    </StyledWrapper>
  );
}

export default Loader;
