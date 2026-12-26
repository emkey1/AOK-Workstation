// mseal(2): ranges of an address space that can no longer be unmapped, moved,
// replaced or given another protection.
//
// Kept beside the page tables rather than in the entries. What is sealed stays
// mapped where it is for as long as the address space lives, so the list only
// ever grows, and an address space that seals nothing -- nearly every one --
// pays a test of sealed_count. A flag on each entry would have to live on a
// lazy reservation too and follow it through every split.
//
// Sorted and disjoint. Changed under the address-space write lock, read under
// either.

// The first sealed range ending after `page`, or sealed_count.
static unsigned mem_seal_after(const struct mem *mem, page_t page) {
    unsigned lo = 0, hi = mem->sealed_count;
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2;
        if (mem->sealed[mid].end > page)
            hi = mid;
        else
            lo = mid + 1;
    }
    return lo;
}

pages_t mem_unsealed_prefix(const struct mem *mem, page_t start, pages_t pages) {
    if (mem->sealed_count == 0)
        return pages;
    unsigned i = mem_seal_after(mem, start);
    if (i == mem->sealed_count || mem->sealed[i].start >= start + pages)
        return pages;
    return mem->sealed[i].start > start ? (pages_t) (mem->sealed[i].start - start) : 0;
}

bool mem_range_sealed(const struct mem *mem, page_t start, pages_t pages) {
    return mem_unsealed_prefix(mem, start, pages) < pages;
}

int mem_seal(struct mem *mem, page_t start, pages_t pages) {
    page_t end = start + pages;
    // The ranges this one meets or touches become one with it.
    unsigned first = start != 0 ? mem_seal_after(mem, start - 1) : 0;
    unsigned last = first;
    while (last < mem->sealed_count && mem->sealed[last].start <= end) {
        if (mem->sealed[last].start < start)
            start = mem->sealed[last].start;
        if (mem->sealed[last].end > end)
            end = mem->sealed[last].end;
        last++;
    }
    if (last == first) {
        struct mem_sealed *grown = realloc(mem->sealed, (mem->sealed_count + 1) * sizeof(*grown));
        if (grown == NULL)
            return _ENOMEM;
        mem->sealed = grown;
        memmove(&grown[first + 1], &grown[first], (mem->sealed_count - first) * sizeof(*grown));
        mem->sealed_count++;
    } else {
        memmove(&mem->sealed[first + 1], &mem->sealed[last],
                (mem->sealed_count - last) * sizeof(*mem->sealed));
        mem->sealed_count -= last - first - 1;
    }
    mem->sealed[first] = (struct mem_sealed) {start, end};
    return 0;
}

int mem_copy_seals(struct mem *dst, const struct mem *src) {
    if (src->sealed_count == 0)
        return 0;
    struct mem_sealed *sealed = malloc(src->sealed_count * sizeof(*sealed));
    if (sealed == NULL)
        return _ENOMEM;
    memcpy(sealed, src->sealed, src->sealed_count * sizeof(*sealed));
    free(dst->sealed);
    dst->sealed = sealed;
    dst->sealed_count = src->sealed_count;
    return 0;
}
