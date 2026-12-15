package com.otilm.core.service;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetObservationDto;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetSourceMatchDto;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.core.dao.entity.Cbom;
import com.otilm.core.dao.entity.Cbom_;
import com.otilm.core.dao.entity.UniquelyIdentifiedAndAudited_;
import com.otilm.core.dao.entity.UniquelyIdentified_;
import com.otilm.core.dao.entity.cbom.CryptoAsset;
import com.otilm.core.dao.entity.cbom.CryptoAssetSearchOccurrence;
import com.otilm.core.dao.entity.cbom.CryptoAssetSearchOccurrence_;
import com.otilm.core.dao.entity.cbom.CryptoAssetSource;
import com.otilm.core.dao.entity.cbom.CryptoAssetSource_;
import com.otilm.core.dao.repository.CbomRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.util.SearchHelper;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Tuple;
import jakarta.persistence.criteria.AbstractQuery;
import jakarta.persistence.criteria.CommonAbstractCriteria;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Expression;
import jakarta.persistence.criteria.From;
import jakarta.persistence.criteria.Order;
import jakarta.persistence.criteria.Path;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import jakarta.persistence.criteria.Selection;
import jakarta.persistence.criteria.Subquery;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import org.hibernate.query.criteria.HibernateCriteriaBuilder;
import org.hibernate.query.criteria.JpaCriteriaQuery;
import org.hibernate.query.criteria.JpaSubQuery;
import org.hibernate.query.criteria.JpaWindow;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class CryptoAssetObservationSearch {

    private static final int MAX_SUGGESTIONS = 100;
    private static final int MAX_DETAIL_OBSERVATIONS = 50;
    private static final String ASSET_UUID = "assetUuid";
    private static final String SOURCE_UUID = "sourceUuid";
    private static final String CBOM_UUID = "cbomUuid";
    private static final String SERIAL_NUMBER = "serialNumber";
    private static final String VERSION = "version";
    private static final String APPLICATION = "application";
    private static final String PRODUCER_HOST = "producerHost";
    private static final String SERVICE = "service";
    private static final String PORT = "port";
    private static final String COMPONENT_REF = "componentRef";
    private static final String LOCATION = "location";
    private static final String OCCURRENCE_INDEX = "occurrenceIndex";
    private static final String OBSERVATION_RANK = "observationRank";

    private static final class ObservationFields {
        private static final Map<String, FilterField> BY_NAME = Arrays
                .stream(FilterField.values())
                .filter(FilterField::isObservationSearch)
                .collect(Collectors.toUnmodifiableMap(FilterField::name, Function.identity()));

        private ObservationFields() {
        }
    }

    private final EntityManager entityManager;
    private final CbomRepository cbomRepository;
    private final CryptoAssetRepository assetRepository;

    private record Term(FilterField field, List<?> values) {
    }

    public record CbomAccess(SecurityFilter list, SecurityFilter detail) {
    }

    public record Filters(List<SearchFilterRequestDto> inventory, List<Term> terms) {

        public boolean active() {
            return !terms.isEmpty();
        }

        private boolean hasOccurrence() {
            return terms.stream().anyMatch(term -> term.field() != FilterField.CBOM_ASSET_APPLICATION);
        }
    }

    private record SourceRows(Root<CryptoAssetSource> source, Root<Cbom> cbom,
            From<?, CryptoAssetSearchOccurrence> occurrence) {

        private Expression<?> value(FilterField field) {
            return switch (field) {
                case CBOM_ASSET_APPLICATION -> source.get(CryptoAssetSource_.application);
                case CBOM_ASSET_PRODUCER_HOST -> occurrence.get(CryptoAssetSearchOccurrence_.producerHost);
                case CBOM_ASSET_SERVICE -> occurrence.get(CryptoAssetSearchOccurrence_.service);
                case CBOM_ASSET_PORT -> occurrence.get(CryptoAssetSearchOccurrence_.port);
                default -> throw new IllegalArgumentException("Invalid observation field " + field);
            };
        }
    }

    public static Filters split(List<SearchFilterRequestDto> filters) {
        List<SearchFilterRequestDto> inventory = new ArrayList<>();
        List<Term> terms = new ArrayList<>();
        if (filters != null) {
            for (SearchFilterRequestDto filter : filters) {
                FilterField field = filter.getFieldSource() == FilterFieldSource.PROPERTY
                        && filter.getFieldIdentifier() != null
                                ? ObservationFields.BY_NAME.get(filter.getFieldIdentifier())
                                : null;
                if (field == null) {
                    inventory.add(filter);
                } else {
                    terms.add(new Term(field, parseValues(filter, field)));
                }
            }
        }
        return new Filters(List.copyOf(inventory), List.copyOf(terms));
    }

    private static List<?> parseValues(SearchFilterRequestDto filter, FilterField field) {
        if (filter.getCondition() != FilterConditionOperator.EQUALS || filter.getValue() == null) {
            throw new ValidationException("Field " + field + " requires EQUALS and a value.");
        }
        Object value = filter.getValue();
        List<?> values = value instanceof List<?> list ? list : List.of(value);
        if (values.isEmpty()) {
            throw new ValidationException("Field " + field + " requires at least one value.");
        }
        if (field == FilterField.CBOM_ASSET_PORT) {
            return values.stream().map(CryptoAssetObservationSearch::parsePort).toList();
        }
        return values.stream().map(item -> parseText(item, field)).toList();
    }

    private static int parsePort(Object value) {
        try {
            int port = Integer.parseInt(String.valueOf(value));
            if (port >= 1 && port <= 65535) {
                return port;
            }
        } catch (NumberFormatException ignored) {
            // Conversion and range violations have the same request contract.
        }
        throw new ValidationException("Observed Port must be an integer from 1 to 65535.");
    }

    private static String parseText(Object value, FilterField field) {
        if (!(value instanceof String text) || text.isBlank() || text.indexOf(0) >= 0) {
            throw new ValidationException("Field " + field + " requires a non-blank text value.");
        }
        return field == FilterField.CBOM_ASSET_PRODUCER_HOST ? text.toLowerCase(Locale.ROOT) : text;
    }

    /** One correlated match preserves the listing's row cardinality for both paging and counts. */
    public Predicate predicate(CriteriaBuilder cb, CommonAbstractCriteria query, Root<CryptoAsset> asset,
            Filters filters, CbomAccess cbomAccess, UUID exactCbom) {
        if (!filters.active()) {
            return cb.conjunction();
        }
        Subquery<Integer> match = query.subquery(Integer.class);
        SourceRows rows = sourceRows(match, filters.hasOccurrence());
        return cb
                .exists(match
                        .select(cb.literal(1))
                        .where(cb
                                .equal(rows.source().get(CryptoAssetSource_.assetUuid),
                                        asset.get(UniquelyIdentifiedAndAudited_.uuid)),
                                matchingPredicate(cb, match, rows, filters, cbomAccess, exactCbom)));
    }

    private static SourceRows sourceRows(AbstractQuery<?> query, boolean joinOccurrence) {
        Root<CryptoAssetSource> source = query.from(CryptoAssetSource.class);
        return new SourceRows(source, query.from(Cbom.class),
                joinOccurrence ? source.join(CryptoAssetSource_.searchOccurrences) : null);
    }

    private Predicate matchingPredicate(CriteriaBuilder cb, CommonAbstractCriteria query, SourceRows rows,
            Filters filters, CbomAccess cbomAccess, UUID exactCbom) {
        List<Predicate> predicates = new ArrayList<>();
        predicates.add(readableSource(cb, query, rows, cbomAccess));
        if (exactCbom != null) {
            predicates.add(cb.equal(rows.source().get(CryptoAssetSource_.cbomUuid), exactCbom));
        }
        for (Term term : filters.terms()) {
            Expression<?> value = rows.value(term.field());
            if (term.field() == FilterField.CBOM_ASSET_PRODUCER_HOST) {
                value = cb.lower(rows.occurrence().get(CryptoAssetSearchOccurrence_.producerHost));
            }
            predicates.add(value.in(term.values()));
        }
        return cb.and(predicates.toArray(Predicate[]::new));
    }

    private Predicate readableSource(CriteriaBuilder cb, CommonAbstractCriteria query, SourceRows rows,
            CbomAccess cbomAccess) {
        return cb
                .and(cb.equal(rows.source().get(CryptoAssetSource_.cbomUuid), rows.cbom().get(Cbom_.uuid)),
                        cbomRepository.objectAccessPredicate(cbomAccess.list(), rows.cbom(), cb, query),
                        cbomRepository.objectAccessPredicate(cbomAccess.detail(), rows.cbom(), cb, query));
    }

    public List<SearchFieldDataDto> catalogue(CbomAccess cbomAccess, SecurityFilter assetFilter) {
        return List
                .of(suggestionField(FilterField.CBOM_ASSET_APPLICATION, cbomAccess, assetFilter),
                        suggestionField(FilterField.CBOM_ASSET_PRODUCER_HOST, cbomAccess, assetFilter),
                        suggestionField(FilterField.CBOM_ASSET_SERVICE, cbomAccess, assetFilter),
                        SearchHelper.prepareSearch(FilterField.CBOM_ASSET_PORT));
    }

    private SearchFieldDataDto suggestionField(FilterField field, CbomAccess cbomAccess, SecurityFilter assetFilter) {
        CriteriaBuilder cb = entityManager.getCriteriaBuilder();
        CriteriaQuery<String> query = cb.createQuery(String.class);
        SourceRows rows = sourceRows(query, field != FilterField.CBOM_ASSET_APPLICATION);
        Root<CryptoAsset> asset = query.from(CryptoAsset.class);
        Expression<?> value = rows.value(field);
        query
                .select(value.as(String.class))
                .distinct(true)
                .where(readableSource(cb, query, rows, cbomAccess),
                        cb
                                .equal(rows.source().get(CryptoAssetSource_.assetUuid),
                                        asset.get(UniquelyIdentifiedAndAudited_.uuid)),
                        assetRepository.objectAccessPredicate(assetFilter, asset, cb, query), cb.isNotNull(value))
                .orderBy(cb.asc(value));
        List<String> values = entityManager.createQuery(query).setMaxResults(MAX_SUGGESTIONS + 1).getResultList();
        return values.isEmpty() || values.size() > MAX_SUGGESTIONS
                ? SearchHelper.prepareTextSearch(field)
                : SearchHelper.prepareSearch(field, values);
    }

    /** Reads one supporting revision per asset in the current page, independent of the detail source cap. */
    public Map<UUID, CryptographicAssetSourceMatchDto> matchingSources(List<UUID> assetUuids, Filters filters,
            CbomAccess cbomAccess, UUID exactCbom) {
        if (assetUuids.isEmpty() || !filters.active()) {
            return Map.of();
        }
        HibernateCriteriaBuilder cb = (HibernateCriteriaBuilder) entityManager.getCriteriaBuilder();
        JpaCriteriaQuery<Tuple> query = cb.createTupleQuery();
        JpaSubQuery<Tuple> ranked = query.subquery(Tuple.class);
        SourceRows rows = sourceRows(ranked, filters.hasOccurrence());
        Path<UUID> asset = rows.source().get(CryptoAssetSource_.assetUuid);
        List<Selection<?>> columns = new ArrayList<>(List
                .of(asset.alias(ASSET_UUID), rows.cbom().get(Cbom_.uuid).alias(CBOM_UUID),
                        rows.cbom().get(Cbom_.serialNumber).alias(SERIAL_NUMBER),
                        rows.cbom().get(Cbom_.version).alias(VERSION),
                        rows.source().get(CryptoAssetSource_.application).alias(APPLICATION)));
        List<Order> order = new ArrayList<>(List.of(cb.asc(rows.source().get(UniquelyIdentified_.uuid))));
        if (filters.hasOccurrence()) {
            columns.addAll(observationColumns(rows.occurrence()));
            order.addAll(observationOrder(cb, rows.occurrence()));
        }
        ranked.where(asset.in(assetUuids), matchingPredicate(cb, ranked, rows, filters, cbomAccess, exactCbom));
        rank(cb, query, ranked, columns, asset, order, 1);
        return entityManager
                .createQuery(query)
                .getResultList()
                .stream()
                .collect(Collectors
                        .toMap(row -> row.get(ASSET_UUID, UUID.class),
                                row -> toSourceMatch(row, filters.hasOccurrence())));
    }

    /** Returns a bounded observation sample for each already authorized detail source. */
    public Map<UUID, List<CryptographicAssetObservationDto>> detailObservations(Set<UUID> sourceUuids) {
        if (sourceUuids.isEmpty()) {
            return Map.of();
        }
        HibernateCriteriaBuilder cb = (HibernateCriteriaBuilder) entityManager.getCriteriaBuilder();
        JpaCriteriaQuery<Tuple> query = cb.createTupleQuery();
        JpaSubQuery<Tuple> ranked = query.subquery(Tuple.class);
        Root<CryptoAssetSearchOccurrence> occurrence = ranked.from(CryptoAssetSearchOccurrence.class);
        Path<UUID> source = occurrence.get(CryptoAssetSearchOccurrence_.sourceUuid);
        List<Selection<?>> columns = new ArrayList<>(observationColumns(occurrence));
        columns.add(source.alias(SOURCE_UUID));
        ranked.where(source.in(sourceUuids));
        Root<Tuple> best = rank(cb, query, ranked, columns, source, observationOrder(cb, occurrence),
                MAX_DETAIL_OBSERVATIONS);
        query.orderBy(cb.asc(best.get(SOURCE_UUID)), cb.asc(best.get(OBSERVATION_RANK)));
        return entityManager
                .createQuery(query)
                .getResultList()
                .stream()
                .collect(Collectors
                        .groupingBy(row -> row.get(SOURCE_UUID, UUID.class),
                                Collectors.mapping(CryptoAssetObservationSearch::toObservation, Collectors.toList())));
    }

    private static Root<Tuple> rank(HibernateCriteriaBuilder cb, JpaCriteriaQuery<Tuple> query,
            JpaSubQuery<Tuple> ranked, List<Selection<?>> columns, Path<UUID> partition, List<Order> order, int limit) {
        JpaWindow window = cb.createWindow().partitionBy(partition).orderBy(order.toArray(Order[]::new));
        List<Selection<?>> selection = new ArrayList<>(columns);
        selection.add(cb.rowNumber(window).alias(OBSERVATION_RANK));
        ranked.multiselect(selection);
        Root<Tuple> best = query.from(ranked);
        query
                .select(cb
                        .tuple(columns
                                .stream()
                                .map(column -> best.get(column.getAlias()).alias(column.getAlias()))
                                .toArray(Selection<?>[]::new)))
                .where(cb.le(best.<Long>get(OBSERVATION_RANK), limit));
        return best;
    }

    private static List<Selection<?>> observationColumns(From<?, CryptoAssetSearchOccurrence> occurrence) {
        return List
                .of(occurrence.get(CryptoAssetSearchOccurrence_.location).alias(LOCATION),
                        occurrence.get(CryptoAssetSearchOccurrence_.componentRef).alias(COMPONENT_REF),
                        occurrence.get(CryptoAssetSearchOccurrence_.occurrenceIndex).alias(OCCURRENCE_INDEX),
                        occurrence.get(CryptoAssetSearchOccurrence_.producerHost).alias(PRODUCER_HOST),
                        occurrence.get(CryptoAssetSearchOccurrence_.service).alias(SERVICE),
                        occurrence.get(CryptoAssetSearchOccurrence_.port).alias(PORT));
    }

    private static List<Order> observationOrder(CriteriaBuilder cb, From<?, CryptoAssetSearchOccurrence> occurrence) {
        return List
                .of(cb.asc(occurrence.get(CryptoAssetSearchOccurrence_.componentRef)),
                        cb.asc(occurrence.get(CryptoAssetSearchOccurrence_.occurrenceIndex)),
                        cb.asc(occurrence.get(UniquelyIdentified_.uuid)));
    }

    private static CryptographicAssetSourceMatchDto toSourceMatch(Tuple row, boolean occurrenceFiltered) {
        var match = new CryptographicAssetSourceMatchDto();
        match.setCbomUuid(row.get(CBOM_UUID, UUID.class));
        match.setSerialNumber(row.get(SERIAL_NUMBER, String.class));
        match.setVersion(row.get(VERSION, Integer.class));
        match.setApplication(row.get(APPLICATION, String.class));
        if (occurrenceFiltered) {
            match.setObservation(toObservation(row));
        }
        return match;
    }

    private static CryptographicAssetObservationDto toObservation(Tuple row) {
        var observation = new CryptographicAssetObservationDto();
        observation.setLocation(row.get(LOCATION, String.class));
        observation.setComponentRef(row.get(COMPONENT_REF, String.class));
        observation.setOccurrenceIndex(row.get(OCCURRENCE_INDEX, Integer.class));
        observation.setProducerHost(row.get(PRODUCER_HOST, String.class));
        observation.setService(row.get(SERVICE, String.class));
        observation.setPort(row.get(PORT, Integer.class));
        return observation;
    }
}
