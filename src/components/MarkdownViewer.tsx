import React from "react";
import { CodeBlock } from "./CodeBlock";

interface MarkdownViewerProps {
  markdown: string;
}

function renderInline(text: string): React.ReactNode[] {
  const tokens = text.split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
  return tokens.map((token, idx) => {
    if (token.startsWith("`") && token.endsWith("`") && token.length >= 2) {
      return (
        <code
          key={idx}
          dir="ltr"
          className="px-1.5 py-0.5 rounded bg-slate-800/90 text-sky-300 font-mono text-[13px] inline-block"
        >
          {token.slice(1, -1)}
        </code>
      );
    }
    if (token.startsWith("**") && token.endsWith("**") && token.length >= 4) {
      return (
        <strong key={idx} className="font-semibold text-white">
          {token.slice(2, -2)}
        </strong>
      );
    }
    return <React.Fragment key={idx}>{token}</React.Fragment>;
  });
}

function renderTextSegment(segment: string, keyPrefix: string) {
  const lines = segment.split("\n");
  const blocks: React.ReactNode[] = [];
  let listItems: string[] = [];
  let orderedItems: string[] = [];
  let tableRows: string[][] = [];

  const flushLists = (idx: number) => {
    if (listItems.length > 0) {
      blocks.push(
        <ul
          key={`${keyPrefix}-ul-${idx}`}
          className="list-disc list-inside space-y-1.5 text-[15px] text-slate-200 leading-relaxed pr-1"
        >
          {listItems.map((item, i) => (
            <li key={i}>{renderInline(item)}</li>
          ))}
        </ul>
      );
      listItems = [];
    }
    if (orderedItems.length > 0) {
      blocks.push(
        <ol
          key={`${keyPrefix}-ol-${idx}`}
          className="list-decimal list-inside space-y-1.5 text-[15px] text-slate-200 leading-relaxed pr-1"
        >
          {orderedItems.map((item, i) => (
            <li key={i}>{renderInline(item)}</li>
          ))}
        </ol>
      );
      orderedItems = [];
    }
    if (tableRows.length > 0) {
      const header = tableRows[0];
      const body = tableRows.slice(1).filter(
        (row) => !row.every((cell) => /^:?-{2,}:?$/.test(cell.trim()))
      );
      blocks.push(
        <div
          key={`${keyPrefix}-tbl-${idx}`}
          className="overflow-x-auto rounded-lg border border-slate-800 my-2"
        >
          <table className="w-full text-sm text-right border-collapse">
            <thead className="bg-slate-900 text-slate-300 border-b border-slate-800">
              <tr>
                {header.map((cell, ci) => (
                  <th key={ci} className="px-3.5 py-2.5 font-semibold whitespace-nowrap">
                    {renderInline(cell.trim())}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-slate-200">
              {body.map((row, ri) => (
                <tr key={ri} className="hover:bg-slate-900/40">
                  {row.map((cell, ci) => (
                    <td key={ci} className="px-3.5 py-2.5">
                      {renderInline(cell.trim())}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
      tableRows = [];
    }
  };

  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim();

    if (!line) {
      flushLists(idx);
      return;
    }

    if (line.startsWith("|") && line.endsWith("|")) {
      const cells = line.slice(1, -1).split("|");
      tableRows.push(cells);
      return;
    } else if (tableRows.length > 0) {
      flushLists(idx);
    }

    if (line.startsWith("### ")) {
      flushLists(idx);
      blocks.push(
        <h3
          key={`${keyPrefix}-h3-${idx}`}
          className="text-base font-semibold text-white pt-3"
        >
          {renderInline(line.slice(4))}
        </h3>
      );
      return;
    }
    if (line.startsWith("## ")) {
      flushLists(idx);
      blocks.push(
        <h2
          key={`${keyPrefix}-h2-${idx}`}
          className="text-lg font-semibold text-white pt-4 pb-1.5 border-b border-slate-800"
        >
          {renderInline(line.slice(3))}
        </h2>
      );
      return;
    }
    if (line.startsWith("# ")) {
      flushLists(idx);
      blocks.push(
        <h1
          key={`${keyPrefix}-h1-${idx}`}
          className="text-xl font-bold text-white pb-2 border-b border-slate-800"
        >
          {renderInline(line.slice(2))}
        </h1>
      );
      return;
    }
    if (/^[-*]\s+/.test(line)) {
      if (orderedItems.length > 0) flushLists(idx);
      listItems.push(line.replace(/^[-*]\s+/, ""));
      return;
    }
    if (/^\d+\.\s+/.test(line)) {
      if (listItems.length > 0) flushLists(idx);
      orderedItems.push(line.replace(/^\d+\.\s+/, ""));
      return;
    }
    if (/^---+$/.test(line)) {
      flushLists(idx);
      blocks.push(<hr key={`${keyPrefix}-hr-${idx}`} className="border-slate-800 my-3" />);
      return;
    }

    flushLists(idx);
    blocks.push(
      <p
        key={`${keyPrefix}-p-${idx}`}
        className="text-[15px] text-slate-200 leading-relaxed"
      >
        {renderInline(line)}
      </p>
    );
  });

  flushLists(lines.length);
  return blocks;
}

export function MarkdownViewer({ markdown }: MarkdownViewerProps) {
  const parts = markdown.split(/(```[\s\S]*?```)/g);
  return (
    <div className="space-y-3">
      {parts.map((part, idx) => {
        if (part.startsWith("```") && part.endsWith("```")) {
          const innerLines = part.slice(3, -3).split("\n");
          const firstLine = innerLines[0]?.trim() ?? "";
          const hasLang = /^[a-zA-Z0-9_+-]+$/.test(firstLine);
          const lang = hasLang ? firstLine : "bash";
          const code = (hasLang ? innerLines.slice(1) : innerLines).join("\n").trim();
          return (
            <div key={idx} className="my-2">
              <CodeBlock code={code} label={lang} compact />
            </div>
          );
        }
        return (
          <React.Fragment key={idx}>
            {renderTextSegment(part, `seg-${idx}`)}
          </React.Fragment>
        );
      })}
    </div>
  );
}
