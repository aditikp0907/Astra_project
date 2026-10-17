import type { ReactNode } from "react";

interface PageContainerProps {
  eyebrow: ReactNode;
  icon: ReactNode;
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}

/**
 * Standard ASTRA page layout: one width, one padding and one header
 * pattern for every page. Rendered inside App's scrolling <main>.
 */
export default function PageContainer({
  eyebrow,
  icon,
  title,
  description,
  actions,
  children,
}: PageContainerProps) {
  return (
    <div className="mx-auto max-w-[1680px] p-6 lg:p-8">
      <header className="mb-8 flex flex-col gap-5 xl:flex-row xl:items-end xl:justify-between print:hidden">
        <div>
          <div className="mb-3 flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-[0.22em] text-cyan-400/70">
            {icon}
            {eyebrow}
          </div>

          <h1 className="text-3xl font-semibold tracking-tight text-white lg:text-4xl">
            {title}
          </h1>

          {description && (
            <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500">
              {description}
            </p>
          )}
        </div>

        {actions && (
          <div className="flex flex-wrap items-center gap-3">
            {actions}
          </div>
        )}
      </header>

      {children}
    </div>
  );
}
